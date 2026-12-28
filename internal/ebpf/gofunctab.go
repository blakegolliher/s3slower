package ebpf

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
)

// Reading a Go binary's tables.
//
// The Go function table (pclntab) of a large program runs to tens of
// megabytes and its ELF symbol tables can too. s3slower looks at every Go
// program on the host, so nothing here loads a table: each is read in place,
// one block at a time, and looking at a binary costs a few hundred kilobytes
// whatever its size.

// tableBlock is how much of a table is held in memory at once.
const tableBlock = 64 << 10

// maxTableSize is the largest table that is read, some ten times as large as
// those of the largest programs. A file that is mostly holes can have one of
// any size and take up no space.
const maxTableSize = 512 << 20

// tableIn returns the size of the table in section s, or an error if it is
// not one that can be read in place. s may be nil.
func tableIn(s *elf.Section) (int64, error) {
	switch {
	case s == nil || s.Type == elf.SHT_NOBITS:
		return 0, errNoTable
	case s.ReaderAt == nil: // debug/elf would need to unpack all of it
		return 0, errors.New("compressed")
	case s.Size > maxTableSize:
		return 0, fmt.Errorf("implausible size of %d bytes", s.Size)
	}
	return int64(s.Size), nil
}

var errNoTable = errors.New("no table")

// A function table starts with a version magic, two zero bytes, the
// instruction size quantum (1 on x86) and the pointer size (8).
var (
	funcTableGo120 = []byte{0xf1, 0xff, 0xff, 0xff, 0, 0, 1, 8} // Go 1.20 and later
	funcTableGo118 = []byte{0xf0, 0xff, 0xff, 0xff, 0, 0, 1, 8} // Go 1.18, 1.19
	funcTableGo116 = []byte{0xfa, 0xff, 0xff, 0xff, 0, 0, 1, 8} // Go 1.16, 1.17
)

var errNotFuncTable = errors.New("not a Go function table")

// goFunc is where one function starts and ends: offsets from the start of
// the Go code, or addresses if the table is a Go 1.16 or 1.17 one.
type goFunc struct {
	Entry, End uint64
}

// funcTable is a Go function table, still on disk.
//
// Its layout, for the parts used here: a header of 8-byte words, a table of
// NUL-terminated function names, and an index with one entry per function
// (where the function starts, where its record is) in address order, ending
// with the address the last function ends at. A function's record holds the
// offset of its name in the name table.
type funcTable struct {
	r    io.ReaderAt
	size int64

	// absolute is set for Go 1.16 and 1.17 tables, which hold addresses and
	// 8-byte fields where later ones hold offsets from the text start and
	// 4-byte fields.
	absolute bool
	// textStart is the start of the Go code as the header records it, which
	// Go 1.18 to 1.25 do and only in builds that know it at link time.
	textStart uint64

	nfunc    uint64
	names    int64 // the name table and where the scan for names stops
	namesEnd int64
	index    int64 // the function index; record offsets count from here too
}

// openFuncTable reads the header of the function table held in the first
// size bytes of r.
func openFuncTable(r io.ReaderAt, size int64) (*funcTable, error) {
	var header [8 + 8*8]byte
	if size < int64(len(header)) {
		return nil, errNotFuncTable
	}
	if err := readFull(r, header[:], 0); err != nil {
		return nil, err
	}
	word := func(i int) uint64 { return binary.LittleEndian.Uint64(header[8+8*i:]) }

	// Words: function count, file count, [text start,] then the offsets of
	// the name table, three tables not used here, and the function index.
	t := &funcTable{r: r, size: size, nfunc: word(0)}
	var names, afterNames, index uint64
	switch {
	case bytes.HasPrefix(header[:], funcTableGo120), bytes.HasPrefix(header[:], funcTableGo118):
		t.textStart, names, afterNames, index = word(2), word(3), word(4), word(7)
	case bytes.HasPrefix(header[:], funcTableGo116):
		t.absolute = true
		names, afterNames, index = word(2), word(3), word(6)
	default:
		return nil, errNotFuncTable
	}

	limit := uint64(size)
	if t.nfunc == 0 || t.nfunc > limit || names >= limit || index >= limit ||
		index+t.nfunc*uint64(2*t.fieldSize())+uint64(t.fieldSize()) > limit {
		return nil, errors.New("malformed Go function table")
	}
	t.names, t.index = int64(names), int64(index)
	// The name table normally ends where the next table starts. If a future
	// layout orders them differently, scanning to the end is still correct.
	t.namesEnd = size
	if afterNames > names && afterNames <= limit {
		t.namesEnd = int64(afterNames)
	}
	return t, nil
}

func (t *funcTable) fieldSize() int {
	if t.absolute {
		return 8
	}
	return 4
}

// lookup finds functions by name. A name that no function has, or that more
// than one has, is left out of the result.
func (t *funcTable) lookup(names ...string) (map[string]goFunc, error) {
	found := make(map[string]goFunc)
	nameOffsets, err := findStrings(t.r, t.names, t.namesEnd, names)
	if err != nil {
		return nil, err
	}
	if len(nameOffsets) == 0 {
		return found, nil
	}

	size := t.fieldSize()
	field := func(b []byte) uint64 {
		if size == 4 {
			return uint64(binary.LittleEndian.Uint32(b))
		}
		return binary.LittleEndian.Uint64(b)
	}

	// The index and the records it points to are both in address order, so
	// two windows moving forward read the table once.
	index, records := newWindow(t.r, t.size), newWindow(t.r, t.size)
	seen := make(map[string]int)
	previous := uint64(0)
	for i := uint64(0); i < t.nfunc; i++ {
		// This function's entry, its record, and the next entry: its end.
		e, err := index.at(t.index+int64(i)*int64(2*size), 3*size)
		if err != nil {
			return nil, err
		}
		entry, record, end := field(e), field(e[size:]), field(e[2*size:])
		if record < previous || record > uint64(t.size) || end < entry {
			return nil, errors.New("malformed Go function table")
		}
		previous = record
		// A record starts with the entry again, then the name's offset.
		nameOffset, err := records.at(t.index+int64(record)+int64(size), 4)
		if err != nil {
			return nil, err
		}
		if name, ok := nameOffsets[binary.LittleEndian.Uint32(nameOffset)]; ok {
			seen[name]++
			found[name] = goFunc{Entry: entry, End: end}
		}
	}
	for name, n := range seen {
		if n > 1 {
			delete(found, name)
		}
	}
	return found, nil
}

// goFuncTable returns the function table of f, or errNoGoTLS if f has none.
func goFuncTable(f *elf.File) (*funcTable, error) {
	// Its own section in most builds; position-independent builds before
	// Go 1.26 put it with the relocated read-only data instead.
	for _, name := range []string{".gopclntab", ".data.rel.ro.gopclntab"} {
		s := f.Section(name)
		size, err := tableIn(s)
		if errors.Is(err, errNoTable) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		t, err := openFuncTable(s, size)
		if errors.Is(err, errNotFuncTable) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		return t, nil
	}

	// Position-independent builds linked by the system linker (cgo) before
	// Go 1.26 have no section for it at all: it sits somewhere in
	// .data.rel.ro, and only a Go binary has a .go.buildinfo section.
	s := f.Section(".data.rel.ro")
	size, err := tableIn(s)
	if errors.Is(err, errNoTable) || f.Section(".go.buildinfo") == nil {
		return nil, errNoGoTLS
	}
	var t *funcTable
	if err == nil {
		t, err = findFuncTable(s, size)
	}
	if err != nil && !errors.Is(err, errNoGoTLS) {
		return nil, fmt.Errorf(".data.rel.ro: %w", err)
	}
	return t, err
}

// findFuncTable looks for a function table in the first size bytes of r, and
// returns errNoGoTLS if there is none.
func findFuncTable(r io.ReaderAt, size int64) (*funcTable, error) {
	// How a table starts is not found elsewhere but by chance.
	const maxCandidates = 16
	var candidates []int64
	magics := [][]byte{funcTableGo120, funcTableGo118, funcTableGo116}
	err := scan(r, 0, size, magics, func(_ int, offset int64) {
		if len(candidates) < maxCandidates {
			candidates = append(candidates, offset)
		}
	})
	if err != nil {
		return nil, err
	}
	slices.Sort(candidates)
	for _, offset := range candidates {
		rest := size - offset
		if t, err := openFuncTable(io.NewSectionReader(r, offset, rest), rest); err == nil {
			return t, nil
		}
	}
	return nil, errNoGoTLS
}

// namedSymbols returns the symbols of f, from either ELF symbol table, that
// have one of the given names. A table that cannot be read is skipped.
func namedSymbols(f *elf.File, names []string) []elf.Symbol {
	var symbols []elf.Symbol
	for _, s := range f.Sections {
		if s.Type != elf.SHT_SYMTAB && s.Type != elf.SHT_DYNSYM {
			continue
		}
		if s.Entsize != elf.Sym64Size || int(s.Link) >= len(f.Sections) {
			continue
		}
		size, err := tableIn(s)
		if err != nil {
			continue
		}
		strtab := f.Sections[s.Link]
		strtabSize, err := tableIn(strtab)
		if err != nil || strtab.Type != elf.SHT_STRTAB {
			continue
		}
		nameOffsets, err := findStrings(strtab, 0, strtabSize, names)
		if err != nil || len(nameOffsets) == 0 {
			continue
		}

		// Elf64_Sym: name offset (4 bytes), info (1), other (1), section
		// (2), value (8), size (8).
		w := newWindow(s, size)
		for off := int64(0); off+elf.Sym64Size <= size; off += elf.Sym64Size {
			sym, err := w.at(off, elf.Sym64Size)
			if err != nil {
				break
			}
			if name, ok := nameOffsets[binary.LittleEndian.Uint32(sym)]; ok {
				symbols = append(symbols, elf.Symbol{
					Name:  name,
					Info:  sym[4],
					Value: binary.LittleEndian.Uint64(sym[8:]),
				})
			}
		}
	}
	return symbols
}

// findStrings looks through r[start:end), a table of NUL-terminated strings,
// for the given names. It returns every offset, counted from start, at which
// one of them is stored.
//
// A function record or an ELF symbol refers to its name by offset, so it has
// one of these names exactly when its offset is in the result. That holds
// where a table stores a name as the tail of a longer one, too: the offset
// then points into the longer string, and this finds it there.
func findStrings(r io.ReaderAt, start, end int64, names []string) (map[uint32]string, error) {
	patterns := make([][]byte, len(names))
	for i, name := range names {
		patterns[i] = append([]byte(name), 0)
	}
	offsets := make(map[uint32]string)
	err := scan(r, start, end, patterns, func(pattern int, offset int64) {
		if offset <= 0xffffffff {
			offsets[uint32(offset)] = names[pattern]
		}
	})
	return offsets, err
}

// scan calls found for each occurrence of a pattern in r[start:end), with
// its offset counted from start. An occurrence may be reported twice.
func scan(r io.ReaderAt, start, end int64, patterns [][]byte, found func(pattern int, offset int64)) error {
	longest := 0
	for _, p := range patterns {
		longest = max(longest, len(p))
	}
	if longest == 0 || longest > tableBlock/2 {
		return errors.New("unusable search pattern")
	}

	buf := make([]byte, tableBlock)
	for pos := start; pos < end; {
		block := buf[:min(int64(len(buf)), end-pos)]
		if err := readFull(r, block, pos); err != nil {
			return err
		}
		for i, p := range patterns {
			for from := 0; ; {
				j := bytes.Index(block[from:], p)
				if j < 0 {
					break
				}
				found(i, pos-start+int64(from+j))
				from += j + 1
			}
		}
		if pos+int64(len(block)) >= end {
			break
		}
		// Step back far enough that an occurrence cut off by the end of
		// this block lies whole in the next.
		pos += int64(len(block) - (longest - 1))
	}
	return nil
}

// window reads small pieces of a table through one block-sized buffer. The
// reads here move forward through a table, so each block is fetched once.
type window struct {
	r    io.ReaderAt
	size int64
	buf  []byte
	off  int64 // where buf[0] is in r
	n    int   // how much of buf is filled
}

func newWindow(r io.ReaderAt, size int64) *window {
	return &window{r: r, size: size, buf: make([]byte, tableBlock)}
}

// at returns the n bytes at offset off. They are valid until the next call.
func (w *window) at(off int64, n int) ([]byte, error) {
	if off < 0 || n > len(w.buf) || off > w.size-int64(n) {
		return nil, io.ErrUnexpectedEOF
	}
	if off < w.off || off+int64(n) > w.off+int64(w.n) {
		w.n = 0
		fill := w.buf[:min(int64(len(w.buf)), w.size-off)]
		if err := readFull(w.r, fill, off); err != nil {
			return nil, err
		}
		w.off, w.n = off, len(fill)
	}
	return w.buf[off-w.off:][:n], nil
}

// readFull fills p from offset off of r. An io.ReaderAt may report io.EOF
// with a read that ends exactly at the end of its data.
func readFull(r io.ReaderAt, p []byte, off int64) error {
	n, err := r.ReadAt(p, off)
	if n == len(p) {
		return nil
	}
	if err == nil || errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}
