package ebpf

import (
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"golang.org/x/arch/x86/x86asm"
)

// Go programs link crypto/tls statically, so there is no shared library to
// probe: every Go binary gets its own uprobes, placed at addresses found by
// reading the binary. This file finds those addresses.
//
// It does not use the ELF symbol table, because release builds are usually
// stripped (go build -ldflags "-s -w"; the MinIO client, rclone and most
// container images). What stripping cannot remove is the function table the
// Go runtime itself needs for stack traces (.gopclntab), which names every
// function and gives its offset from the start of the Go code.

const (
	goTLSWrite = "crypto/tls.(*Conn).Write"
	goTLSRead  = "crypto/tls.(*Conn).Read"
	goTLSClose = "crypto/tls.(*Conn).Close"

	// goEntryPoint is where a program linked by the Go linker starts.
	goEntryPoint = "_rt0_amd64_linux"
)

// goAnchorFuncs are looked up along with the functions to probe. Their
// addresses can be known from outside the function table, which settles
// where the Go code starts when the table itself does not say: the entry
// point, and the functions every cgo build exports to its C side.
var goAnchorFuncs = []string{goEntryPoint, "crosscall2", "_cgo_topofstack", "_cgo_panic"}

// GoTLSProbePoints says where to probe crypto/tls in one Go binary.
type GoTLSProbePoints struct {
	Write uint64 // file offset of crypto/tls.(*Conn).Write
	Read  uint64 // file offset of crypto/tls.(*Conn).Read
	// ReadReturns are the offsets, from the start of Read, of each of its
	// return instructions. Go programs cannot take uretprobes (the runtime
	// moves goroutine stacks, and with them the hijacked return address), so
	// the response is picked up by a plain uprobe on every RET instead.
	ReadReturns []uint64
	// WriteReturns are those of Write.
	WriteReturns []uint64
	Close        uint64 // file offset of crypto/tls.(*Conn).Close, or 0
}

// errNoGoTLS reports a file that is not a Go program using crypto/tls. It is
// the ordinary outcome for most executables, not a failure.
var errNoGoTLS = errors.New("not a Go program that uses crypto/tls")

// analyzeGoTLSBinary locates the crypto/tls probe points in the executable at
// path. It returns errNoGoTLS when there is nothing to probe, and any other
// error when the program does use crypto/tls but cannot be probed safely.
//
// Safely matters: a uprobe replaces one byte of the target's code. Put in the
// wrong place it corrupts an instruction in someone else's process, so every
// address is checked against the code before it is returned.
func analyzeGoTLSBinary(path string) (*GoTLSProbePoints, error) {
	return recovering(func() (*GoTLSProbePoints, error) { return findGoTLS(path) })
}

// recovering returns what analyze does, or its panic as an error. debug/elf
// and x86asm are not made for files that somebody has prepared, and anybody
// who can start a program can have s3slower read one.
func recovering(analyze func() (*GoTLSProbePoints, error)) (points *GoTLSProbePoints, err error) {
	defer func() {
		if r := recover(); r != nil {
			points, err = nil, fmt.Errorf("unreadable: %v", r)
		}
	}()
	return analyze()
}

func findGoTLS(path string) (*GoTLSProbePoints, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNoGoTLS
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return findGoTLSIn(file)
}

// findGoTLSIn is findGoTLS for an open file. That it cannot be read now says
// nothing about what is in it, so what came of that is not the answer: the
// error is, whatever was made of it on the way.
func findGoTLSIn(file io.ReaderAt) (*GoTLSProbePoints, error) {
	r := &programReader{file: file}
	points, err := locateGoTLS(r)
	if err != nil && r.failed != nil {
		return nil, r.failed
	}
	return points, err
}

// programReader reads a program file and remembers the first time that the
// system failed to. debug/elf does not always pass such an error on: since Go
// 1.27 it reports a file without an ELF identifier.
type programReader struct {
	file   io.ReaderAt
	failed error
}

func (r *programReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.file.ReadAt(p, off)
	var errno syscall.Errno
	if r.failed == nil && errors.As(err, &errno) {
		r.failed = err
	}
	return n, err
}

func locateGoTLS(r io.ReaderAt) (*GoTLSProbePoints, error) {
	f, err := elf.NewFile(r)
	if err != nil {
		return nil, errNoGoTLS
	}

	if f.Machine != elf.EM_X86_64 {
		return nil, errNoGoTLS
	}
	table, err := goFuncTable(f)
	if err != nil {
		return nil, err
	}
	funcs, err := table.lookup(append([]string{goTLSWrite, goTLSRead, goTLSClose}, goAnchorFuncs...)...)
	if err != nil {
		return nil, fmt.Errorf("unreadable Go function table: %w", err)
	}
	write, hasWrite := funcs[goTLSWrite]
	read, hasRead := funcs[goTLSRead]
	if !hasWrite || !hasRead {
		return nil, errNoGoTLS
	}

	textStart, err := goTextStart(f, table, funcs)
	if err != nil {
		return nil, err
	}

	writeCode, writeOff, err := readFunc(f, textStart+write.Entry, write.End-write.Entry)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", goTLSWrite, err)
	}
	readCode, readOff, err := readFunc(f, textStart+read.Entry, read.End-read.Entry)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", goTLSRead, err)
	}
	for name, code := range map[string][]byte{goTLSWrite: writeCode, goTLSRead: readCode} {
		if !startsWithStackCheck(code) {
			return nil, fmt.Errorf("%s does not start with the Go stack check; "+
				"the function was not found where expected, or the binary predates Go 1.17", name)
		}
	}
	readReturns, err := returnOffsets(readCode)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", goTLSRead, err)
	}
	writeReturns, err := returnOffsets(writeCode)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", goTLSWrite, err)
	}

	points := &GoTLSProbePoints{Write: writeOff, WriteReturns: writeReturns, Read: readOff, ReadReturns: readReturns}
	// A program can be traced without this one.
	if fn, ok := funcs[goTLSClose]; ok {
		code, offset, err := readFunc(f, textStart+fn.Entry, fn.End-fn.Entry)
		if err == nil && startsWithStackCheck(code) {
			points.Close = offset
		}
	}
	return points, nil
}

// goTextStart returns the address of the start of the Go code, which the
// function table's offsets are relative to. funcs holds the functions looked
// up in that table.
//
// Up to Go 1.25 the table header records it. Go 1.26 removed that field, and
// position-independent builds leave it to be filled in at load time, so when
// it is missing the address is worked out from a function whose address is
// known some other way. Every rule here is exact; none of them guesses.
func goTextStart(f *elf.File, table *funcTable, funcs map[string]goFunc) (uint64, error) {
	if table.absolute {
		return 0, nil
	}

	text := f.Section(".text")
	if text != nil && table.textStart >= text.Addr && table.textStart < text.Addr+text.Size {
		return table.textStart, nil
	}

	// Linked by the Go linker: the Go code is the whole .text section and
	// the program's entry point is the runtime's own. Checking that the
	// entry point lands exactly on that function proves both.
	if text != nil {
		if rt0, ok := funcs[goEntryPoint]; ok && text.Addr+rt0.Entry == f.Entry {
			return text.Addr, nil
		}
	}

	// Linked by the system linker (cgo, distribution packages): C start-up
	// code comes first, so .text does not begin with the Go code. Such
	// builds export a few Go functions for the C side, sometimes all of
	// them, in a dynamic symbol table that stripping leaves in place.
	names := make([]string, 0, len(funcs))
	for name := range funcs {
		names = append(names, name)
	}
	return textStartFromSymbols(namedSymbols(f, names), funcs)
}

// textStartFromSymbols works out where the Go code starts from the functions
// that both an ELF symbol table and the Go function table name: a symbol's
// address less the function's offset. All of them must give the same answer.
func textStartFromSymbols(symbols []elf.Symbol, funcs map[string]goFunc) (uint64, error) {
	var start uint64
	found := false
	for _, s := range symbols {
		if elf.ST_TYPE(s.Info) != elf.STT_FUNC || s.Value == 0 {
			continue
		}
		fn, ok := funcs[s.Name]
		if !ok || s.Value < fn.Entry {
			continue
		}
		if found && s.Value-fn.Entry != start {
			return 0, fmt.Errorf("symbols disagree about where the Go code starts (%#x or %#x)", start, s.Value-fn.Entry)
		}
		start, found = s.Value-fn.Entry, true
	}
	if !found {
		return 0, errors.New("cannot tell where the Go code starts: the binary is stripped, " +
			"was linked by the system linker and exports no Go function")
	}
	return start, nil
}

// readFunc returns the size bytes of code at virtual address addr and the
// file offset they come from. It fails unless the whole range lies in one
// executable segment of the file.
func readFunc(f *elf.File, addr, size uint64) (code []byte, fileOffset uint64, err error) {
	// Both functions are a kilobyte or two; anything far from that means
	// the table was misread.
	const maxFuncSize = 1 << 20
	if size == 0 || size > maxFuncSize {
		return nil, 0, fmt.Errorf("implausible function size %d", size)
	}
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || p.Flags&elf.PF_X == 0 {
			continue
		}
		if addr < p.Vaddr || addr+size > p.Vaddr+p.Filesz {
			continue
		}
		code = make([]byte, size)
		if _, err := p.ReadAt(code, int64(addr-p.Vaddr)); err != nil {
			return nil, 0, fmt.Errorf("read code at %#x: %w", addr, err)
		}
		return code, addr - p.Vaddr + p.Off, nil
	}
	return nil, 0, fmt.Errorf("address %#x is not in the program's code", addr)
}

// startsWithStackCheck reports whether code opens the way a Go function
// compiled for the register calling convention (Go 1.17+) does, by comparing
// the stack pointer with the stack bound of the goroutine held in R14:
//
//	cmp rsp, [r14+0x10]                        small frames
//	lea r12, [rsp-N] ; cmp r12, [r14+0x10]     large frames
//
// Which register the compiler uses for a large frame does not matter, as long
// as it is one and the same: what is compared has to be the stack pointer.
//
// Both functions probed here are big enough to always have it. Finding it
// confirms two things at once: the address really is the start of a Go
// function, and R14 holds the goroutine there, which the BPF program relies
// on to pair a Read's return with its entry.
func startsWithStackCheck(code []byte) bool {
	first, err := x86asm.Decode(code, 64)
	if err != nil {
		return false
	}
	if comparesWithStackBound(first, x86asm.RSP) {
		return true
	}
	if first.Op != x86asm.LEA {
		return false
	}
	lowest, isReg := first.Args[0].(x86asm.Reg)
	from, isMem := first.Args[1].(x86asm.Mem)
	// The decoder leaves the sign of a 32-bit displacement to its caller.
	if !isReg || !isMem || from.Base != x86asm.RSP || from.Index != 0 || int32(from.Disp) >= 0 {
		return false
	}
	second, err := x86asm.Decode(code[first.Len:], 64)
	return err == nil && comparesWithStackBound(second, lowest)
}

// comparesWithStackBound reports whether inst is cmp reg, [r14+0x10].
func comparesWithStackBound(inst x86asm.Inst, reg x86asm.Reg) bool {
	bound, ok := inst.Args[1].(x86asm.Mem)
	return inst.Op == x86asm.CMP && inst.Args[0] == reg &&
		ok && bound.Base == x86asm.R14 && bound.Index == 0 && bound.Disp == 0x10
}

// returnOffsets decodes a whole function and returns the offset of each RET
// in it. It fails if any instruction cannot be decoded: past that point the
// instruction boundaries are unknown, and a 0xC3 byte in the middle of some
// other instruction is not a return.
func returnOffsets(code []byte) ([]uint64, error) {
	// Each gets a probe of its own. The real ones have fewer than ten.
	const maxReturns = 64
	var returns []uint64
	for pos := 0; pos < len(code); {
		inst, err := x86asm.Decode(code[pos:], 64)
		if err != nil {
			return nil, fmt.Errorf("cannot decode the instruction at +%#x: %w", pos, err)
		}
		if inst.Op == x86asm.RET {
			returns = append(returns, uint64(pos))
		}
		pos += inst.Len
	}
	if len(returns) == 0 {
		return nil, errors.New("no return instruction found")
	}
	if len(returns) > maxReturns {
		return nil, fmt.Errorf("implausible number of returns: %d", len(returns))
	}
	return returns, nil
}

// isGoBinary reports whether the file at path was built by the Go toolchain.
// It reads only the section table, so it is cheap enough to run on every
// executable on the machine.
func isGoBinary(path string) bool {
	f, err := elf.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	return f.Section(".go.buildinfo") != nil
}
