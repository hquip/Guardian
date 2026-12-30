package offline

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"unicode/utf16"
)

type memoryRange struct {
	offset, address, size uint64
}

type MemoryModule struct {
	Path    string `json:"path"`
	Address uint64 `json:"address"`
	Size    uint64 `json:"size"`
}

type dumpLayout struct {
	architecture, process string
	modules               []MemoryModule
	ranges                []memoryRange
}

type dumpReader struct {
	io.ReaderAt
	size uint64
}

func (r dumpReader) read(off, n uint64) ([]byte, error) {
	const maxMetadata = 32 << 20
	if off > r.size || n > r.size-off || n > maxMetadata {
		return nil, fmt.Errorf("invalid or truncated dump metadata at %#x (length %#x)", off, n)
	}
	b := make([]byte, int(n))
	return b, diskRead(r, b, int64(off))
}

func (r dumpReader) addRange(d *dumpLayout, off, addr, n uint64) error {
	if n == 0 {
		return nil
	}
	if n > math.MaxUint64-addr {
		return errors.New("dump memory address range overflows")
	}
	if off >= r.size {
		return fmt.Errorf("memory range at %#x is missing", off)
	}
	d.ranges = append(d.ranges, memoryRange{off, addr, min(n, r.size-off)})
	if n > r.size-off {
		return fmt.Errorf("memory range at %#x is truncated", off)
	}
	return nil
}

type dumpProblems struct {
	errs []error
	n    int
}

func (p *dumpProblems) add(err error) {
	if err != nil {
		p.n++
		if len(p.errs) < 8 {
			p.errs = append(p.errs, err)
		}
	}
}

func (p dumpProblems) err() error {
	if p.n > len(p.errs) {
		return errors.Join(errors.Join(p.errs...), fmt.Errorf("%d more dump errors", p.n-len(p.errs)))
	}
	return errors.Join(p.errs...)
}

func parseMinidump(r dumpReader) (d dumpLayout, err error) {
	h, err := r.read(0, 32)
	if err != nil {
		return d, err
	}
	if u16(h[4:]) != 0xa793 {
		return d, errors.New("invalid minidump version")
	}
	count, dir := uint64(u32(h[8:])), uint64(u32(h[12:]))
	if count == 0 || count > 65536 || dir < 32 || dir >= r.size {
		return d, errors.New("missing or invalid minidump stream directory")
	}
	var p dumpProblems
	if available := (r.size - dir) / 12; count > available {
		p.add(errors.New("truncated minidump stream directory"))
		count = available
	}
	table, err := r.read(dir, count*12)
	if err != nil {
		return d, err
	}
	seen := map[uint32]bool{}
	for i := uint64(0); i < count; i++ {
		entry := table[i*12:]
		kind, size, off := u32(entry), uint64(u32(entry[4:])), uint64(u32(entry[8:]))
		if kind == 0 && size == 0 {
			continue
		}
		if size > 0 && (off < 32 || off > r.size || size > r.size-off) {
			p.add(fmt.Errorf("minidump stream %d has invalid or truncated bounds", kind))
			if off < 32 || off >= r.size {
				continue
			}
			size = r.size - off
		}
		switch kind {
		case 4, 5, 7, 9:
			if seen[kind] {
				p.add(fmt.Errorf("duplicate minidump stream %d", kind))
				continue
			}
			seen[kind] = true
		default:
			continue
		}
		b, err := r.read(off, size)
		if err != nil {
			p.add(fmt.Errorf("minidump stream %d: %w", kind, err))
			continue
		}
		switch kind {
		case 4:
			p.add(minidumpModules(r, b, &d))
		case 5, 9:
			p.add(minidumpRanges(r, b, kind == 9, &d))
		case 7:
			if len(b) < 56 {
				p.add(errors.New("truncated minidump system info"))
				continue
			}
			switch arch := u16(b); arch {
			case 0:
				d.architecture = "x86"
			case 5:
				d.architecture = "arm"
			case 6:
				d.architecture = "ia64"
			case 9:
				d.architecture = "amd64"
			case 12:
				d.architecture = "arm64"
			default:
				d.architecture = fmt.Sprintf("minidump:%d", arch)
			}
			if csd := uint64(u32(b[24:])); csd != 0 {
				_, err := minidumpString(r, csd)
				p.add(err)
			}
		}
	}
	return d, p.err()
}

func minidumpString(r dumpReader, off uint64) (string, error) {
	h, err := r.read(off, 4)
	if err != nil {
		return "", err
	}
	n := uint64(u32(h))
	if n > 65536 || n%2 != 0 {
		return "", errors.New("invalid minidump string length")
	}
	b, err := r.read(off+4, n)
	if err != nil {
		return "", err
	}
	chars := make([]uint16, n/2)
	for j := range chars {
		chars[j] = u16(b[j*2:])
	}
	return strings.TrimRight(string(utf16.Decode(chars)), "\x00"), nil
}

func minidumpModules(r dumpReader, b []byte, d *dumpLayout) error {
	const stride = 108
	if len(b) < 4 {
		return errors.New("truncated minidump module list")
	}
	count := uint64(u32(b))
	b = b[4:]
	var p dumpProblems
	if available := uint64(len(b) / stride); count > available {
		p.add(errors.New("truncated minidump module records"))
		count = available
	}
	for i := uint64(0); i < count; i++ {
		m := b[i*stride:]
		start, size, off := u64(m), uint64(u32(m[8:])), uint64(u32(m[20:]))
		if size == 0 || size > math.MaxUint64-start || off < 32 {
			p.add(fmt.Errorf("invalid minidump module %d", i))
			continue
		}
		path, err := minidumpString(r, off)
		if err != nil || path == "" {
			p.add(fmt.Errorf("minidump module %d has no readable path: %v", i, err))
			continue
		}
		d.modules = append(d.modules, MemoryModule{path, start, size})
		for _, pos := range []int{76, 84} {
			n, off := uint64(u32(m[pos:])), uint64(u32(m[pos+4:]))
			if n > 0 && (off < 32 || off > r.size || n > r.size-off) {
				p.add(fmt.Errorf("minidump module %d has a truncated debug record", i))
			}
		}
	}
	return p.err()
}

func minidumpRanges(r dumpReader, b []byte, wide bool, d *dumpLayout) error {
	const stride = 16
	header := 4
	if wide {
		header = 16
	}
	if len(b) < header {
		return errors.New("truncated minidump memory list")
	}
	count, base := uint64(u32(b)), uint64(0)
	if wide {
		count, base = u64(b), u64(b[8:])
	}
	b = b[header:]
	var p dumpProblems
	if available := uint64(len(b) / stride); count > available {
		p.add(errors.New("truncated minidump memory descriptors"))
		count = available
	}
	for i := uint64(0); i < count; i++ {
		m := b[i*stride:]
		off, n := uint64(u32(m[12:])), uint64(u32(m[8:]))
		if wide {
			off, n = base, u64(m[8:])
			if n > math.MaxUint64-base {
				p.add(errors.New("minidump memory64 offsets overflow"))
				break
			}
			base += n
		}
		if n > 0 && off < 32 {
			p.add(errors.New("invalid minidump memory data offset"))
			continue
		}
		p.add(r.addRange(d, off, u64(m), n))
	}
	return p.err()
}

func parseELFCore(r dumpReader) (d dumpLayout, err error) {
	f, err := elf.NewFile(r)
	if err != nil {
		return d, err
	}
	if f.Type != elf.ET_CORE {
		return d, errors.New("ELF file is not an ET_CORE dump")
	}
	d.architecture = f.Machine.String()
	wordSize := 4
	if f.Class == elf.ELFCLASS64 {
		wordSize = 8
	}
	var p dumpProblems
	for _, prog := range f.Progs {
		switch prog.Type {
		case elf.PT_LOAD:
			if prog.Filesz > prog.Memsz {
				p.add(errors.New("ELF core PT_LOAD file size exceeds memory size"))
			}
			p.add(r.addRange(&d, prog.Off, prog.Vaddr, min(prog.Filesz, prog.Memsz)))
		case elf.PT_NOTE:
			b, err := r.read(prog.Off, prog.Filesz)
			if err != nil {
				p.add(err)
				continue
			}
			p.add(elfCoreNotes(b, wordSize, f.ByteOrder, &d))
		}
	}
	return d, p.err()
}

func elfCoreNotes(b []byte, wordSize int, order binary.ByteOrder, d *dumpLayout) error {
	var p dumpProblems
	for len(b) >= 12 {
		nameLen, descLen, kind := uint64(order.Uint32(b)), uint64(order.Uint32(b[4:])), order.Uint32(b[8:])
		b = b[12:]
		descStart := (nameLen + 3) &^ 3
		end := descStart + ((descLen + 3) &^ 3)
		if end > uint64(len(b)) {
			return errors.Join(p.err(), errors.New("truncated ELF core note"))
		}
		name, desc := b[:nameLen], b[descStart:descStart+descLen]
		b = b[end:]
		if string(bytes.TrimRight(name, "\x00")) != "CORE" {
			continue
		}
		switch kind {
		case 3: // NT_PRPSINFO
			switch {
			case wordSize == 8 && len(desc) >= 136:
				d.process = cString(desc[40:56])
			case wordSize == 4 && len(desc) == 124:
				d.process = cString(desc[28:44])
			case wordSize == 4 && len(desc) >= 128:
				d.process = cString(desc[32:48])
			default:
				p.add(errors.New("invalid ELF NT_PRPSINFO size"))
			}
		case 0x46494c45: // NT_FILE
			p.add(elfCoreFiles(desc, wordSize, order, d))
		}
	}
	if len(bytes.Trim(b, "\x00")) != 0 {
		p.add(errors.New("truncated ELF core note header"))
	}
	return p.err()
}

func cString(b []byte) string {
	name, _, _ := bytes.Cut(b, []byte{0})
	return string(name)
}

func elfCoreFiles(b []byte, wordSize int, order binary.ByteOrder, d *dumpLayout) error {
	word := func(b []byte) uint64 {
		if wordSize == 4 {
			return uint64(order.Uint32(b))
		}
		return order.Uint64(b)
	}
	if len(b) < 2*wordSize {
		return errors.New("truncated ELF NT_FILE header")
	}
	count := word(b)
	b = b[2*wordSize:]
	stride := 3 * wordSize
	if count > uint64(len(b)/stride) || count > 1<<20 {
		return errors.New("invalid ELF NT_FILE mapping count")
	}
	paths := b[int(count)*stride:]
	var p dumpProblems
	for i := 0; i < int(count); i++ {
		path, rest, ok := bytes.Cut(paths, []byte{0})
		if !ok {
			return errors.Join(p.err(), errors.New("truncated ELF NT_FILE mapping paths"))
		}
		paths = rest
		record := b[i*stride:]
		start, end := word(record), word(record[wordSize:])
		if len(path) == 0 || end <= start {
			p.add(fmt.Errorf("invalid ELF NT_FILE mapping %d", i))
			continue
		}
		d.modules = append(d.modules, MemoryModule{string(path), start, end - start})
	}
	return p.err()
}

func mergeDumpRanges(ranges []memoryRange) []memoryRange {
	sort.Slice(ranges, func(i, j int) bool {
		a, b := ranges[i], ranges[j]
		if a.offset != b.offset {
			return a.offset < b.offset
		}
		if a.address != b.address {
			return a.address < b.address
		}
		return a.size < b.size
	})
	merged := ranges[:0]
	for _, r := range ranges {
		if len(merged) > 0 {
			prev := &merged[len(merged)-1]
			delta := r.offset - prev.offset
			if delta <= prev.size && r.address >= prev.address && r.address-prev.address == delta {
				prev.size = max(prev.size, delta+r.size)
				continue
			}
		}
		merged = append(merged, r)
	}
	return merged
}
