package ebpf

import (
	"bytes"
	"debug/elf"
	"debug/gosym"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const tlsClientSource = `package main

import (
	"crypto/tls"
	"os"
)

func main() {
	conn, err := tls.Dial("tcp", os.Args[1], nil)
	if err != nil {
		os.Exit(1)
	}
	buf := make([]byte, 16)
	conn.Write(buf)
	conn.Read(buf)
}
`

const helloSource = `package main

func main() { println("no TLS here") }
`

// buildGo compiles source into a new executable with the toolchain running
// the tests, so each Go release's way of laying out a binary gets checked.
func buildGo(t *testing.T, source string, cgo bool, args ...string) string {
	t.Helper()
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("the go tool is needed to build test programs")
	}
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.go"), []byte(source), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module probe\n\ngo 1.21\n"), 0o644))

	out := filepath.Join(dir, "prog")
	cmd := exec.Command(goTool, append(append([]string{"build", "-o", out}, args...), ".")...)
	cmd.Dir = dir
	cgoEnabled := "CGO_ENABLED=0"
	if cgo {
		cgoEnabled = "CGO_ENABLED=1"
	}
	cmd.Env = append(os.Environ(), cgoEnabled, "GOFLAGS=", "GOWORK=off")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %v: %v\n%s", args, err, output)
	}
	return out
}

// symbolTableProbePoints reads the two functions' file offsets and Read's
// size from the ELF symbol table: the ground truth for an unstripped binary.
func symbolTableProbePoints(t *testing.T, path string) (write, writeSize, read, readSize uint64, ok bool) {
	t.Helper()
	f, err := elf.Open(path)
	require.NoError(t, err)
	defer f.Close()

	fileOffset := func(addr uint64) uint64 {
		for _, p := range f.Progs {
			if p.Type == elf.PT_LOAD && addr >= p.Vaddr && addr < p.Vaddr+p.Filesz {
				return addr - p.Vaddr + p.Off
			}
		}
		t.Fatalf("%s: address %#x is not in a loaded segment", path, addr)
		return 0
	}
	symbols, _ := f.Symbols()
	dynamic, _ := f.DynamicSymbols()
	for _, s := range append(symbols, dynamic...) {
		switch s.Name {
		case goTLSWrite:
			write, writeSize = fileOffset(s.Value), s.Size
		case goTLSRead:
			read, readSize = fileOffset(s.Value), s.Size
		}
	}
	return write, writeSize, read, readSize, write != 0 && read != 0
}

// The function that ends a connection is found as well, in the same places.
func TestAnalyzeGoTLSBinaryFindsClose(t *testing.T) {
	self, err := os.Executable()
	require.NoError(t, err)
	points, err := analyzeGoTLSBinary(self)
	require.NoError(t, err)
	require.NotZero(t, points.Close)

	f, err := elf.Open(self)
	require.NoError(t, err)
	defer f.Close()
	symbols, err := f.Symbols()
	if errors.Is(err, elf.ErrNoSymbols) {
		t.Skip("this test program is stripped")
	}
	require.NoError(t, err)
	for _, s := range symbols {
		if s.Name != goTLSClose {
			continue
		}
		text := f.Section(".text")
		assert.Equal(t, s.Value-text.Addr+text.Offset, points.Close)
		return
	}
	t.Fatal(goTLSClose + " is not in the symbol table")
}

func hasSymbolTable(t *testing.T, path string) bool {
	t.Helper()
	f, err := elf.Open(path)
	require.NoError(t, err)
	defer f.Close()
	return f.Section(".symtab") != nil
}

// requireReturnsInside checks that every return offset is a RET byte inside
// the function that starts at file offset read.
func requireReturnsInside(t *testing.T, path string, read, readSize uint64, returns []uint64) {
	t.Helper()
	file, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotEmpty(t, returns)
	for i, offset := range returns {
		require.Less(t, offset, readSize, "return %d lies outside the function", i)
		require.Equal(t, byte(0xC3), file[read+offset], "return %d is not a RET instruction", i)
		if i > 0 {
			require.Greater(t, offset, returns[i-1])
		}
	}
}

// The probe points found in a stripped binary must be the ones the symbol
// table of the same program, built unstripped, gives.
func TestAnalyzeGoTLSBinaryFindsStrippedFunctions(t *testing.T) {
	if testing.Short() {
		t.Skip("builds several Go programs")
	}
	_, gccErr := exec.LookPath("gcc")

	layouts := []struct {
		name       string
		cgo        bool
		args       []string
		linkerArgs string
	}{
		{name: "static"},
		{name: "position independent", args: []string{"-buildmode=pie"}},
		{name: "system linker", cgo: true, linkerArgs: "-linkmode=external"},
		{name: "system linker, position independent", cgo: true, args: []string{"-buildmode=pie"}, linkerArgs: "-linkmode=external"},
	}
	for _, layout := range layouts {
		t.Run(layout.name, func(t *testing.T) {
			if layout.cgo && gccErr != nil {
				t.Skip("gcc is needed to link with the system linker")
			}
			t.Parallel()

			withSymbols := buildGo(t, tlsClientSource, layout.cgo, append(layout.args, "-ldflags="+layout.linkerArgs)...)
			stripped := buildGo(t, tlsClientSource, layout.cgo, append(layout.args, "-ldflags=-s -w "+layout.linkerArgs)...)
			require.True(t, hasSymbolTable(t, withSymbols))
			require.False(t, hasSymbolTable(t, stripped), "the stripped build still has a symbol table")

			wantWrite, writeSize, wantRead, readSize, ok := symbolTableProbePoints(t, withSymbols)
			require.True(t, ok, "test program does not define the crypto/tls functions")

			for _, path := range []string{withSymbols, stripped} {
				points, err := analyzeGoTLSBinary(path)
				require.NoError(t, err)
				assert.Equal(t, wantWrite, points.Write, "file offset of Write")
				assert.Equal(t, wantRead, points.Read, "file offset of Read")
				requireReturnsInside(t, path, points.Read, readSize, points.ReadReturns)
				requireReturnsInside(t, path, points.Write, writeSize, points.WriteReturns)
			}
		})
	}
}

// Binaries to check beyond the ones built here, for example distribution
// packages: S3SLOWER_GOTLS_CORPUS="/usr/bin/rclone /usr/local/bin/mc".
// Where a binary has symbols the result must agree with them.
func TestAnalyzeGoTLSBinaryCorpus(t *testing.T) {
	paths := strings.Fields(os.Getenv("S3SLOWER_GOTLS_CORPUS"))
	if len(paths) == 0 {
		t.Skip("S3SLOWER_GOTLS_CORPUS is not set")
	}
	for _, path := range paths {
		requireLookupMatchesReference(t, path)
		points, err := analyzeGoTLSBinary(path)
		wantWrite, writeSize, wantRead, readSize, ok := symbolTableProbePoints(t, path)
		if err != nil {
			assert.False(t, ok, "%s defines the crypto/tls functions but was refused: %v", path, err)
			t.Logf("%s: not traced: %v", path, err)
			continue
		}
		if !ok {
			t.Logf("%s: write %#x read %#x returns %v (no symbols to compare with)", path, points.Write, points.Read, points.ReadReturns)
			continue
		}
		assert.Equal(t, wantWrite, points.Write, "%s: file offset of Write", path)
		assert.Equal(t, wantRead, points.Read, "%s: file offset of Read", path)
		requireReturnsInside(t, path, points.Read, readSize, points.ReadReturns)
		requireReturnsInside(t, path, points.Write, writeSize, points.WriteReturns)
		t.Logf("%s: agrees with its symbol table", path)
	}
}

func TestAnalyzeGoTLSBinaryIgnoresOtherPrograms(t *testing.T) {
	notELF := filepath.Join(t.TempDir(), "script")
	require.NoError(t, os.WriteFile(notELF, []byte("#!/bin/sh\necho hi\n"), 0o755))

	for name, path := range map[string]string{
		"missing file":       filepath.Join(t.TempDir(), "nope"),
		"not an ELF file":    notELF,
		"Go without TLS":     buildGo(t, helloSource, false, "-ldflags=-s -w"),
		"non-Go ELF program": "/bin/sh",
	} {
		t.Run(name, func(t *testing.T) {
			if name == "non-Go ELF program" {
				if _, err := os.Stat(path); err != nil {
					t.Skip("no /bin/sh")
				}
			}
			points, err := analyzeGoTLSBinary(path)
			assert.ErrorIs(t, err, errNoGoTLS)
			assert.Nil(t, points)
			assert.Equal(t, name == "Go without TLS", isGoBinary(path))
		})
	}
}

// A function that does not look like the Go function it should be must stop
// the binary from being probed at all: a probe in the wrong place corrupts
// the traced program.
func TestAnalyzeGoTLSBinaryRefusesUnexpectedCode(t *testing.T) {
	path := buildGo(t, tlsClientSource, false, "-ldflags=-s -w")
	points, err := analyzeGoTLSBinary(path)
	require.NoError(t, err)

	corrupt := func(t *testing.T, offset uint64, code []byte) string {
		t.Helper()
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		copy(data[offset:], code)
		out := filepath.Join(t.TempDir(), "prog")
		require.NoError(t, os.WriteFile(out, data, 0o755))
		return out
	}

	t.Run("no stack check at the entry", func(t *testing.T) {
		// push rbp; mov rbp, rsp: how a C function starts.
		_, err := analyzeGoTLSBinary(corrupt(t, points.Read, []byte{0x55, 0x48, 0x89, 0xe5}))
		require.Error(t, err)
		assert.NotErrorIs(t, err, errNoGoTLS, "must be reported, not skipped silently")
		assert.Contains(t, err.Error(), "stack check")
	})

	t.Run("undecodable instruction in Read", func(t *testing.T) {
		// 0x06 (push es) does not exist in 64-bit mode.
		_, err := analyzeGoTLSBinary(corrupt(t, points.Read+points.ReadReturns[0], []byte{0x06}))
		require.Error(t, err)
		assert.NotErrorIs(t, err, errNoGoTLS)
		assert.Contains(t, err.Error(), "cannot decode")
	})
}

func TestStartsWithStackCheck(t *testing.T) {
	tests := []struct {
		name string
		code []byte
		want bool
	}{
		{"small frame", []byte{0x49, 0x3b, 0x66, 0x10, 0x0f, 0x86, 0, 0, 0, 0}, true},
		{"large frame, 8-bit size", []byte{0x4c, 0x8d, 0x64, 0x24, 0xb8, 0x4d, 0x3b, 0x66, 0x10}, true},
		{"large frame, 32-bit size", []byte{0x4c, 0x8d, 0xa4, 0x24, 0x78, 0xff, 0xff, 0xff, 0x4d, 0x3b, 0x66, 0x10}, true},
		{"Go 1.16: goroutine from thread-local storage", []byte{0x64, 0x48, 0x8b, 0x0c, 0x25, 0xf8, 0xff, 0xff, 0xff, 0x48, 0x3b, 0x61, 0x10}, false},
		{"C prologue", []byte{0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20}, false},
		{"compares with another field of the goroutine", []byte{0x49, 0x3b, 0x66, 0x18}, false},
		{"compares through another register", []byte{0x49, 0x3b, 0x67, 0x10}, false},
		{"compares another register than the stack pointer", []byte{0x49, 0x3b, 0x46, 0x10}, false},
		{"large frame, another scratch register", []byte{0x4c, 0x8d, 0x6c, 0x24, 0xb8, 0x4d, 0x3b, 0x6e, 0x10}, true},
		{"compares another register than it computed", []byte{0x4c, 0x8d, 0x64, 0x24, 0xb8, 0x4d, 0x3b, 0x6e, 0x10}, false},
		{"computes from another register than the stack pointer", []byte{0x4c, 0x8d, 0x65, 0xb8, 0x4d, 0x3b, 0x66, 0x10}, false},
		{"computes an address above the stack pointer", []byte{0x4c, 0x8d, 0x64, 0x24, 0x48, 0x4d, 0x3b, 0x66, 0x10}, false},
		{"another instruction before the comparison", []byte{0x90, 0x49, 0x3b, 0x66, 0x10}, false},
		{"cut off after the address", []byte{0x4c, 0x8d, 0x64, 0x24, 0xb8}, false},
		{"check comes too late", []byte{0x90, 0x90, 0x49, 0x3b, 0x66, 0x10}, false},
		{"padding", []byte{0xcc, 0xcc, 0xcc, 0xcc}, false},
		{"empty", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, startsWithStackCheck(tt.code))
		})
	}
}

func TestReturnOffsets(t *testing.T) {
	t.Run("a 0xC3 byte inside another instruction is not a return", func(t *testing.T) {
		code := []byte{
			0xb8, 0xc3, 0x00, 0x00, 0x00, // mov eax, 0xc3
			0xc3,                   // ret
			0x48, 0x8d, 0x04, 0xc3, // lea rax, [rbx+rax*8]
			0xc3, // ret
		}
		returns, err := returnOffsets(code)
		require.NoError(t, err)
		assert.Equal(t, []uint64{5, 10}, returns)
	})

	t.Run("undecodable code", func(t *testing.T) {
		_, err := returnOffsets([]byte{0x90, 0x06, 0xc3})
		assert.ErrorContains(t, err, "+0x1")
	})

	t.Run("no return", func(t *testing.T) {
		_, err := returnOffsets([]byte{0x90, 0x90})
		assert.Error(t, err)
	})
}

func TestGoTextStart(t *testing.T) {
	const textAddr, textSize = 0x401000, 0x100000

	file := func(entry uint64) *elf.File {
		return &elf.File{
			FileHeader: elf.FileHeader{Entry: entry},
			Sections: []*elf.Section{
				{SectionHeader: elf.SectionHeader{Name: ".text", Addr: textAddr, Size: textSize}},
			},
		}
	}
	funcs := map[string]goFunc{goEntryPoint: {Entry: 0x7000, End: 0x7010}}

	t.Run("recorded in the table header", func(t *testing.T) {
		// Does not have to be the start of .text: C start-up code may precede it.
		start, err := goTextStart(file(0x401040), &funcTable{textStart: textAddr + 0x100}, funcs)
		require.NoError(t, err)
		assert.Equal(t, uint64(textAddr+0x100), start)
	})

	t.Run("header empty, entry point is the Go runtime's", func(t *testing.T) {
		start, err := goTextStart(file(textAddr+0x7000), &funcTable{}, funcs)
		require.NoError(t, err)
		assert.Equal(t, uint64(textAddr), start)
	})

	t.Run("a header value outside the code is not believed", func(t *testing.T) {
		start, err := goTextStart(file(textAddr+0x7000), &funcTable{textStart: 0x10}, funcs)
		require.NoError(t, err)
		assert.Equal(t, uint64(textAddr), start)
	})

	t.Run("nothing to go by", func(t *testing.T) {
		// Entry point is C start-up code, and no symbols at all.
		_, err := goTextStart(file(textAddr+0x40), &funcTable{}, funcs)
		assert.ErrorContains(t, err, "cannot tell where the Go code starts")
	})

	t.Run("Go 1.17 tables hold addresses", func(t *testing.T) {
		start, err := goTextStart(file(textAddr+0x40), &funcTable{absolute: true}, funcs)
		require.NoError(t, err)
		assert.Zero(t, start)
	})
}

func TestTextStartFromSymbols(t *testing.T) {
	fn := elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC)
	object := elf.ST_INFO(elf.STB_GLOBAL, elf.STT_OBJECT)
	offsets := map[string]goFunc{
		"crosscall2":      {Entry: 0x9fa00},
		"_cgo_topofstack": {Entry: 0x71e40},
	}
	const start = 0x402100

	t.Run("exported Go functions fix the start", func(t *testing.T) {
		got, err := textStartFromSymbols([]elf.Symbol{
			{Name: "malloc", Info: fn},                        // imported: no address
			{Name: "crosscall2", Info: object, Value: 0x1000}, // not a function
			{Name: "x_cgo_init", Info: fn, Value: 0x401800},   // C function
			{Name: "runtime.dup", Info: fn, Value: 0x480000},  // unknown to the function table
			{Name: "crosscall2", Info: fn, Value: start + 0x9fa00},
			{Name: "_cgo_topofstack", Info: fn, Value: start + 0x71e40},
		}, offsets)
		require.NoError(t, err)
		assert.Equal(t, uint64(start), got)
	})

	t.Run("symbols that disagree are not trusted", func(t *testing.T) {
		_, err := textStartFromSymbols([]elf.Symbol{
			{Name: "crosscall2", Info: fn, Value: start + 0x9fa00},
			{Name: "_cgo_topofstack", Info: fn, Value: start + 0x71e40 + 0x100},
		}, offsets)
		assert.ErrorContains(t, err, "disagree")
	})

	t.Run("no usable symbol", func(t *testing.T) {
		_, err := textStartFromSymbols([]elf.Symbol{{Name: "malloc", Info: fn}}, offsets)
		assert.ErrorContains(t, err, "cannot tell where the Go code starts")
	})
}

func TestPipelineTracesEachGoBinaryOnce(t *testing.T) {
	tlsClient := buildGo(t, tlsClientSource, false, "-ldflags=-s -w")
	hello := buildGo(t, helloSource, false, "-ldflags=-s -w")

	tracer := NewMockTracer()
	require.NoError(t, tracer.Load())
	pipeline := newPipeline(tracer, NewMockLibraryFinder(), PipelineConfig{Mode: ProbeModeAuto})

	pipeline.traceGoBinary(hello)
	pipeline.traceGoBinary("/bin/sh")
	assert.Empty(t, tracer.probes, "nothing to attach to in programs without crypto/tls")

	pipeline.traceGoBinary(tlsClient)
	assert.Equal(t, []string{goTLSWrite, goTLSRead}, tracer.probes)

	// The same program started again (every exec is reported).
	pipeline.traceGoBinary(tlsClient)
	assert.Equal(t, []string{goTLSWrite, goTLSRead}, tracer.probes, "probes must not be attached twice")
}

// tableFuncs reads every function of a Go binary with the standard library's
// parser, which loads the whole table: the reference for funcTable.lookup.
func tableFuncs(t *testing.T, path string) map[string][]goFunc {
	t.Helper()
	f, err := elf.Open(path)
	require.NoError(t, err)
	defer f.Close()

	var data []byte
	for _, name := range []string{".gopclntab", ".data.rel.ro.gopclntab", ".data.rel.ro"} {
		s := f.Section(name)
		if s == nil {
			continue
		}
		data, err = s.Data()
		require.NoError(t, err)
		start := -1
		for _, magic := range [][]byte{funcTableGo120, funcTableGo118, funcTableGo116} {
			if i := bytes.Index(data, magic); i >= 0 && (start < 0 || i < start) {
				start = i
			}
		}
		if start >= 0 {
			data = data[start:]
			break
		}
		data = nil
	}
	require.NotNil(t, data, "%s has no Go function table", path)

	table, err := gosym.NewTable(nil, gosym.NewLineTable(data, 0))
	require.NoError(t, err)
	funcs := make(map[string][]goFunc, len(table.Funcs))
	for _, fn := range table.Funcs {
		funcs[fn.Name] = append(funcs[fn.Name], goFunc{Entry: fn.Entry, End: fn.End})
	}
	return funcs
}

// requireLookupMatchesReference looks up a spread of functions, the ones the
// tracer needs among them, and compares with the reference parser.
func requireLookupMatchesReference(t *testing.T, path string) {
	t.Helper()
	want := tableFuncs(t, path)
	names := append([]string{goTLSWrite, goTLSRead, "no.such/function", "crypto/tls.(*Conn).Writ"}, goAnchorFuncs...)
	sampled, shared := 0, 0
	for name, defs := range want { // a few hundred more, whichever the map yields
		switch {
		case len(defs) > 1 && shared < 20: // and names that several functions share
			shared++
		case len(defs) == 1 && sampled < 300:
			sampled++
		default:
			continue
		}
		names = append(names, name)
	}

	f, err := elf.Open(path)
	require.NoError(t, err)
	defer f.Close()
	table, err := goFuncTable(f)
	require.NoError(t, err)
	got, err := table.lookup(names...)
	require.NoError(t, err)

	checked := 0
	for _, name := range names {
		fn, found := got[name]
		if len(want[name]) != 1 {
			assert.False(t, found, "%s: %q is defined %d times and must not be returned", path, name, len(want[name]))
			continue
		}
		require.True(t, found, "%s: %q not found", path, name)
		assert.Equal(t, want[name][0], fn, "%s: %q", path, name)
		checked++
	}
	// A few of the sampled names are defined more than once, and static
	// builds have no cgo functions, so not every name can be compared.
	require.Greater(t, checked, 200)
	require.Contains(t, got, goTLSWrite)
	require.Contains(t, got, goTLSRead)
}

// The table reader must agree with the standard library's on real binaries,
// in each layout the linker produces.
func TestFuncTableLookupMatchesReferenceParser(t *testing.T) {
	if testing.Short() {
		t.Skip("builds several Go programs")
	}
	_, gccErr := exec.LookPath("gcc")
	layouts := []struct {
		name string
		cgo  bool
		args []string
	}{
		{name: "static", args: []string{"-ldflags=-s -w"}},
		{name: "position independent", args: []string{"-buildmode=pie", "-ldflags=-s -w"}},
		{name: "system linker", cgo: true, args: []string{"-ldflags=-s -w -linkmode=external"}},
		{name: "system linker, position independent", cgo: true, args: []string{"-buildmode=pie", "-ldflags=-s -w -linkmode=external"}},
	}
	for _, layout := range layouts {
		t.Run(layout.name, func(t *testing.T) {
			if layout.cgo && gccErr != nil {
				t.Skip("gcc is needed to link with the system linker")
			}
			t.Parallel()
			requireLookupMatchesReference(t, buildGo(t, tlsClientSource, layout.cgo, layout.args...))
		})
	}
}

// Looking at a binary must not load its tables: s3slower examines every Go
// program on the host, and the tables of large ones run to tens of megabytes.
func TestAnalyzeGoTLSBinaryReadsTablesInPlace(t *testing.T) {
	path := buildGo(t, tlsClientSource, false, "-ldflags=-s -w")
	f, err := elf.Open(path)
	require.NoError(t, err)
	tableSize := f.Section(".gopclntab").Size
	f.Close()
	require.Greater(t, tableSize, uint64(1<<20), "test program too small to show the difference")

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err = analyzeGoTLSBinary(path)
	runtime.ReadMemStats(&after)
	require.NoError(t, err)

	allocated := after.TotalAlloc - before.TotalAlloc
	assert.Less(t, allocated, tableSize/2, "allocated %d KiB for a %d KiB function table", allocated>>10, tableSize>>10)
}

func TestFindStrings(t *testing.T) {
	// A string table that shares tails, as ELF linkers write them: "bar" is
	// stored only as the end of "foobar".
	table := []byte("\x00foobar\x00baz\x00barn\x00foo\x00")
	got, err := findStrings(bytes.NewReader(table), 0, int64(len(table)), []string{"bar", "foo", "foobar", "missing"})
	require.NoError(t, err)
	assert.Equal(t, map[uint32]string{
		1:  "foobar",
		4:  "bar", // inside "foobar"
		17: "foo",
	}, got, `"barn" and the "foo" that starts "foobar" are other strings`)

	t.Run("a name that straddles two blocks", func(t *testing.T) {
		for _, lead := range []int{tableBlock - 9, tableBlock - 5, tableBlock - 1, tableBlock, 2*tableBlock - 3} {
			table := append(bytes.Repeat([]byte{'x'}, lead), "\x00needle\x00tail\x00"...)
			got, err := findStrings(bytes.NewReader(table), 0, int64(len(table)), []string{"needle", "tail"})
			require.NoError(t, err)
			assert.Equal(t, map[uint32]string{uint32(lead + 1): "needle", uint32(lead + 8): "tail"}, got, "lead %d", lead)
		}
	})

	t.Run("offsets count from the start of the range", func(t *testing.T) {
		table := []byte("skip\x00skip\x00name\x00")
		got, err := findStrings(bytes.NewReader(table), 5, int64(len(table)), []string{"name", "skip"})
		require.NoError(t, err)
		assert.Equal(t, map[uint32]string{0: "skip", 5: "name"}, got)
	})

	t.Run("range past the end of the data", func(t *testing.T) {
		_, err := findStrings(bytes.NewReader([]byte("ab\x00")), 0, 100, []string{"ab"})
		assert.Error(t, err)
	})
}

func TestWindow(t *testing.T) {
	data := make([]byte, 3*tableBlock+100)
	for i := range data {
		data[i] = byte(i * 7)
	}
	w := newWindow(bytes.NewReader(data), int64(len(data)))
	for _, off := range []int{0, 10, tableBlock - 2, tableBlock + 1, 5, 3*tableBlock + 96, 2 * tableBlock} {
		got, err := w.at(int64(off), 4)
		require.NoError(t, err)
		assert.Equal(t, data[off:off+4], got, "offset %d", off)
	}
	for _, off := range []int64{-1, int64(len(data)) - 3, int64(len(data)) + 10} {
		_, err := w.at(off, 4)
		assert.Error(t, err, "offset %d", off)
	}
}

func TestOpenFuncTableRejectsBadHeaders(t *testing.T) {
	header := func(magic []byte, words ...uint64) []byte {
		h := make([]byte, 4096)
		copy(h, magic)
		for i, w := range words {
			binary.LittleEndian.PutUint64(h[8+8*i:], w)
		}
		return h
	}
	open := func(h []byte) error {
		_, err := openFuncTable(bytes.NewReader(h), int64(len(h)))
		return err
	}
	// function count, file count, text start, names, next table, -, -, index
	require.NoError(t, open(header(funcTableGo120, 10, 1, 0, 100, 200, 0, 0, 300)))

	assert.ErrorIs(t, open(header([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})), errNotFuncTable)
	assert.ErrorIs(t, open(make([]byte, 16)), errNotFuncTable, "too short to hold a header")
	for name, h := range map[string][]byte{
		"no functions":                 header(funcTableGo120, 0, 1, 0, 100, 200, 0, 0, 300),
		"names beyond the table":       header(funcTableGo120, 10, 1, 0, 5000, 6000, 0, 0, 300),
		"index beyond the table":       header(funcTableGo120, 10, 1, 0, 100, 200, 0, 0, 5000),
		"index runs past the table":    header(funcTableGo120, 500, 1, 0, 100, 200, 0, 0, 300),
		"function count beyond reason": header(funcTableGo120, 1<<62, 1, 0, 100, 200, 0, 0, 300),
	} {
		err := open(h)
		require.Error(t, err, name)
		assert.NotErrorIs(t, err, errNotFuncTable, name)
	}
}

type tableFunc struct {
	name  string
	entry uint64
}

// buildFuncTable lays out a function table as the Go linker does, in either
// generation of the format, so both can be tested without an old toolchain.
func buildFuncTable(magic []byte, textStart uint64, funcs []tableFunc, end uint64) []byte {
	wide := bytes.Equal(magic, funcTableGo116) // 8-byte fields and addresses
	put := func(b []byte, v uint64) []byte {
		if wide {
			return binary.LittleEndian.AppendUint64(b, v)
		}
		return binary.LittleEndian.AppendUint32(b, uint32(v))
	}
	fieldSize := 4
	if wide {
		fieldSize = 8
	}

	var names []byte
	nameOffsets := make([]uint32, len(funcs))
	for i, f := range funcs {
		nameOffsets[i] = uint32(len(names))
		names = append(append(names, f.name...), 0)
	}

	// The index, then the records it points to.
	indexSize := len(funcs)*2*fieldSize + fieldSize
	var index, records []byte
	for i, f := range funcs {
		index = put(put(index, f.entry), uint64(indexSize+len(records)))
		records = put(records, f.entry)
		records = binary.LittleEndian.AppendUint32(records, nameOffsets[i])
		records = append(records, make([]byte, 20+i%5)...) // the rest of a record varies in length
	}
	index = put(index, end)

	const headerSize = 8 + 8*8
	namesAt := uint64(headerSize)
	afterNames := namesAt + uint64(len(names))
	indexAt := afterNames + 64 // other tables sit in between

	words := []uint64{uint64(len(funcs)), 1, textStart, namesAt, afterNames, afterNames, afterNames, indexAt}
	if wide {
		words = append(words[:2], words[3:]...) // no text start in this generation
	}
	table := append([]byte{}, magic...)
	for _, w := range words {
		table = binary.LittleEndian.AppendUint64(table, w)
	}
	table = append(table, make([]byte, headerSize-len(table))...)
	table = append(table, names...)
	table = append(table, make([]byte, 64)...)
	table = append(table, index...)
	return append(table, records...)
}

func TestFuncTableLookup(t *testing.T) {
	for name, tt := range map[string]struct {
		magic []byte
		base  uint64 // Go 1.16 and 1.17 tables hold addresses
	}{
		"Go 1.20 and later": {funcTableGo120, 0},
		"Go 1.18 and 1.19":  {funcTableGo118, 0},
		"Go 1.16 and 1.17":  {funcTableGo116, 0x401000},
	} {
		t.Run(name, func(t *testing.T) {
			data := buildFuncTable(tt.magic, 0x402000, []tableFunc{
				{"runtime.first", tt.base + 0x100},
				{"pkg.twice", tt.base + 0x200},
				{"crypto/tls.(*Conn).Write", tt.base + 0x300},
				{"pkg.twice", tt.base + 0x400},
				{"crypto/tls.(*Conn).Read", tt.base + 0x500},
			}, tt.base+0x580)

			table, err := openFuncTable(bytes.NewReader(data), int64(len(data)))
			require.NoError(t, err)
			assert.Equal(t, tt.base != 0, table.absolute)
			if !table.absolute {
				assert.Equal(t, uint64(0x402000), table.textStart)
			}

			got, err := table.lookup("crypto/tls.(*Conn).Read", "crypto/tls.(*Conn).Write", "runtime.first",
				"pkg.twice", "pkg.missing", "tls.(*Conn).Read")
			require.NoError(t, err)
			assert.Equal(t, map[string]goFunc{
				"runtime.first":            {Entry: tt.base + 0x100, End: tt.base + 0x200},
				"crypto/tls.(*Conn).Write": {Entry: tt.base + 0x300, End: tt.base + 0x400},
				// The last function ends where the index says the code does.
				"crypto/tls.(*Conn).Read": {Entry: tt.base + 0x500, End: tt.base + 0x580},
			}, got, "a name two functions share, a missing one and the tail of another are left out")
		})
	}

	t.Run("a table many blocks long", func(t *testing.T) {
		funcs := make([]tableFunc, 30000)
		for i := range funcs {
			funcs[i] = tableFunc{fmt.Sprintf("pkg%d.function%d", i%97, i), uint64(i) * 0x40}
		}
		data := buildFuncTable(funcTableGo120, 0, funcs, uint64(len(funcs))*0x40)
		require.Greater(t, len(data), 8*tableBlock)

		table, err := openFuncTable(bytes.NewReader(data), int64(len(data)))
		require.NoError(t, err)
		wanted := []int{0, 1, 2047, 14999, 29998, 29999}
		names := make([]string, len(wanted))
		for i, n := range wanted {
			names[i] = funcs[n].name
		}
		got, err := table.lookup(names...)
		require.NoError(t, err)
		require.Len(t, got, len(wanted))
		for _, n := range wanted {
			assert.Equal(t, goFunc{Entry: uint64(n) * 0x40, End: uint64(n+1) * 0x40}, got[funcs[n].name], funcs[n].name)
		}
	})

	t.Run("cut short", func(t *testing.T) {
		data := buildFuncTable(funcTableGo120, 0, []tableFunc{{"a.b", 0x10}, {"c.d", 0x20}}, 0x30)
		table, err := openFuncTable(bytes.NewReader(data), int64(len(data)))
		require.NoError(t, err)
		table.r, table.size = bytes.NewReader(data[:len(data)-30]), int64(len(data)-30)
		_, err = table.lookup("c.d")
		assert.Error(t, err)
	})
}

// A function size comes from the binary being examined. One that makes no
// sense must be refused before any memory is set aside for it.
func TestReadFuncRejectsImplausibleSizes(t *testing.T) {
	path := buildGo(t, tlsClientSource, false, "-ldflags=-s -w")
	points, err := analyzeGoTLSBinary(path)
	require.NoError(t, err)

	f, err := elf.Open(path)
	require.NoError(t, err)
	defer f.Close()
	var text *elf.Prog
	for _, p := range f.Progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 {
			text = p
		}
	}
	require.NotNil(t, text)
	addr := points.Read - text.Off + text.Vaddr

	code, offset, err := readFunc(f, addr, 64)
	require.NoError(t, err)
	assert.Len(t, code, 64)
	assert.Equal(t, points.Read, offset)

	for _, size := range []uint64{0, 2 << 20, 1 << 40, ^uint64(0) - addr + 1} {
		_, _, err := readFunc(f, addr, size)
		assert.Error(t, err, "size %d", size)
	}
	_, _, err = readFunc(f, text.Vaddr+text.Filesz-8, 64)
	assert.Error(t, err, "runs past the end of the code")
}

// Anybody who can run a program can have s3slower, which runs as root, read
// it. Whatever is in the file, that must not end s3slower or keep it busy.

// setSectionFlag sets a flag of a section in the ELF file at path.
func setSectionFlag(t *testing.T, path, section string, flag elf.SectionFlag) {
	t.Helper()
	file, err := os.ReadFile(path)
	require.NoError(t, err)
	f, err := elf.NewFile(bytes.NewReader(file))
	require.NoError(t, err)
	index := slices.IndexFunc(f.Sections, func(s *elf.Section) bool { return s.Name == section })
	require.Positive(t, index, section)
	headers := binary.LittleEndian.Uint64(file[0x28:])
	flags := file[headers+uint64(index)*64+8:] // of an Elf64_Shdr
	binary.LittleEndian.PutUint64(flags, binary.LittleEndian.Uint64(flags)|uint64(flag))
	require.NoError(t, os.WriteFile(path, file, 0o755))
}

func TestAnalyzeGoTLSBinaryCompressedTables(t *testing.T) {
	// debug/elf has no reader for a section with this flag. It is on no table
	// that a program needs when it runs.
	t.Run("function table", func(t *testing.T) {
		path := buildGo(t, tlsClientSource, false)
		setSectionFlag(t, path, ".gopclntab", elf.SHF_COMPRESSED)
		points, err := analyzeGoTLSBinary(path)
		assert.Nil(t, points)
		assert.ErrorContains(t, err, ".gopclntab")
		assert.NotErrorIs(t, err, errNoGoTLS, "it may use crypto/tls, so this is worth a message")
	})
	t.Run("symbol tables", func(t *testing.T) {
		for _, section := range []string{".symtab", ".strtab"} {
			path := buildGo(t, tlsClientSource, false)
			setSectionFlag(t, path, section, elf.SHF_COMPRESSED)
			f, err := elf.Open(path)
			require.NoError(t, err)
			defer f.Close()
			assert.Empty(t, namedSymbols(f, []string{goTLSRead}), section)
		}
	})
}

// countingReader counts what is read from a table.
type countingReader struct {
	io.ReaderAt
	reads int
	bytes int64
}

func (r *countingReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.ReaderAt.ReadAt(p, off)
	r.reads++
	r.bytes += int64(n)
	return n, err
}

func TestFuncTableHostile(t *testing.T) {
	funcs := make([]tableFunc, 30000)
	for i := range funcs {
		funcs[i] = tableFunc{fmt.Sprintf("pkg%d.function%d", i%97, i), uint64(i) * 0x40}
	}
	good := buildFuncTable(funcTableGo120, 0, funcs, uint64(len(funcs))*0x40)

	t.Run("records in no order", func(t *testing.T) {
		data := bytes.Clone(good)
		index := binary.LittleEndian.Uint64(data[8+7*8:])
		first := binary.LittleEndian.Uint32(data[index+4:])
		last := binary.LittleEndian.Uint32(data[index+uint64(len(funcs)-1)*8+4:])
		for i := range funcs { // each record is far from the one before
			record := first
			if i%2 == 1 {
				record = last
			}
			binary.LittleEndian.PutUint32(data[index+uint64(i)*8+4:], record)
		}
		r := &countingReader{ReaderAt: bytes.NewReader(data)}
		table, err := openFuncTable(r, int64(len(data)))
		require.NoError(t, err)
		_, err = table.lookup(funcs[7].name)
		assert.Error(t, err)
		assert.Less(t, r.bytes, 4*int64(len(data)))
	})

	t.Run("nothing but starts of tables", func(t *testing.T) {
		data := bytes.Repeat(funcTableGo120, 1<<17)
		r := &countingReader{ReaderAt: bytes.NewReader(data)}
		_, err := findFuncTable(r, int64(len(data)))
		assert.ErrorIs(t, err, errNoGoTLS)
		assert.Less(t, r.reads, 100)
	})

	t.Run("one among other things", func(t *testing.T) {
		data := append(append(bytes.Repeat([]byte("x"), 100000), funcTableGo118...), good...)
		table, err := findFuncTable(bytes.NewReader(data), int64(len(data)))
		require.NoError(t, err)
		found, err := table.lookup(funcs[7].name)
		require.NoError(t, err)
		assert.Equal(t, goFunc{Entry: 7 * 0x40, End: 8 * 0x40}, found[funcs[7].name])
	})
}

// Each return takes a probe, and attaching one takes the kernel a while.
func TestReturnOffsetsRefusesTooMany(t *testing.T) {
	_, err := returnOffsets(bytes.Repeat([]byte{0xc3}, 1000))
	assert.ErrorContains(t, err, "returns")
}

// The packages that read these files were not written for hostile ones.
func TestPanicOnAFileIsAnError(t *testing.T) {
	points, err := recovering(func() (*GoTLSProbePoints, error) {
		var nothing []byte
		_ = nothing[4]
		return &GoTLSProbePoints{}, nil
	})
	assert.Nil(t, points)
	assert.ErrorContains(t, err, "index out of range")
	assert.NotErrorIs(t, err, errNoGoTLS)
}

// failingReader is a file on a disk that fails once, at the nth read.
type failingReader struct {
	io.ReaderAt
	reads, nth int
}

func (r *failingReader) ReadAt(p []byte, off int64) (int, error) {
	r.reads++
	if r.reads == r.nth {
		return 0, &os.PathError{Op: "read", Path: "program", Err: syscall.EIO}
	}
	return r.ReaderAt.ReadAt(p, off)
}

// Whichever read fails, the outcome is that error and nothing said about the
// program, which is then tried again. It is found the next time.
func TestReadErrorSaysNothingAboutTheProgram(t *testing.T) {
	file, err := os.ReadFile(buildGo(t, tlsClientSource, false, "-ldflags=-s -w"))
	require.NoError(t, err)
	r := &failingReader{ReaderAt: bytes.NewReader(file)}
	want, err := findGoTLSIn(r)
	require.NoError(t, err)
	require.Greater(t, r.reads, 5)

	failed := 0
	for nth := 1; nth <= r.reads; nth++ {
		points, err := findGoTLSIn(&failingReader{ReaderAt: bytes.NewReader(file), nth: nth})
		if err == nil {
			// All that can be done without is where a connection is closed.
			points.Close = want.Close
			assert.Equal(t, want, points, "read %d", nth)
			continue
		}
		failed++
		assert.ErrorIs(t, err, syscall.EIO, "read %d", nth)
		assert.NotErrorIs(t, err, errNoGoTLS, "read %d", nth)
	}
	assert.Greater(t, failed, 5)
}

// What is in a file does not change by trying again.
func TestFileThatIsNoProgram(t *testing.T) {
	for _, content := range []string{"", "x", "#!/bin/sh\n", "\x7fELF", strings.Repeat("not a program ", 100)} {
		_, err := findGoTLSIn(strings.NewReader(content))
		assert.ErrorIs(t, err, errNoGoTLS, "%.20q", content)
	}
	_, err := analyzeGoTLSBinary(filepath.Join(t.TempDir(), "gone"))
	assert.ErrorIs(t, err, errNoGoTLS)
}
