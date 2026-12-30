package offline

import (
	"bytes"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"strings"
)

// DiskPartition describes a bounded byte region and, for partitioned media,
// the on-disk table entry that defines it.
type DiskPartition struct {
	Index      int    `json:"index"`
	Scheme     string `json:"scheme"`
	TypeGUID   string `json:"typeGuid,omitempty"`
	TypeMBR    byte   `json:"typeMbr,omitempty"`
	Name       string `json:"name,omitempty"`
	StartLBA   uint64 `json:"startLba"`
	EndLBA     uint64 `json:"endLba"`
	SectorSize int64  `json:"sectorSize"`
	Offset     int64  `json:"offset"`
	Size       int64  `json:"size"`
	Filesystem string `json:"filesystem,omitempty"`
}

var errDiskUnsupported = errors.New("unsupported disk format")

func diskRead(r io.ReaderAt, data []byte, off int64) error {
	n, err := r.ReadAt(data, off)
	if n == len(data) {
		return nil
	}
	if err == nil || errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return fmt.Errorf("offset %#x: %w", off, err)
}

func diskPartitions(r io.ReaderAt, size int64) ([]DiskPartition, error) {
	var boot [512]byte
	if err := diskRead(r, boot[:], 0); err != nil {
		return nil, fmt.Errorf("disk boot sector: %w", err)
	}
	mbr := u16(boot[510:]) == 0xaa55
	protective := false
	if mbr {
		for i := range 4 {
			protective = protective || boot[446+i*16+4] == 0xee
		}
	}
	for _, sector := range []int64{512, 4096} {
		var signature [8]byte
		if diskRead(r, signature[:], sector) == nil && string(signature[:]) == "EFI PART" {
			parts, err := readGPT(r, size, sector)
			if !protective {
				err = errors.Join(err, errors.New("GPT protective MBR missing or corrupt"))
			}
			return parts, err
		}
	}
	if protective {
		for _, sector := range []int64{512, 4096} {
			if size < sector*3 || size%sector != 0 {
				continue
			}
			p, err := readGPTAt(r, size, sector, uint64(size/sector-1))
			if len(p) != 0 || err == nil {
				return p, errors.Join(errors.New("primary GPT header missing or corrupt; using backup"), err)
			}
		}
		return nil, errors.New("protective MBR without a readable GPT header")
	}
	if fs, err := diskFilesystem(r, size); fs != "" || err != nil {
		if err != nil {
			return nil, err
		}
		sector := int64(512)
		if fs == "ntfs" {
			if n := int64(u16(boot[11:])); n == 512 || n == 4096 {
				sector = n
			}
		}
		return []DiskPartition{{Index: 1, Scheme: "raw", Filesystem: fs, SectorSize: sector, Size: size, EndLBA: uint64((size - 1) / sector)}}, nil
	}
	if mbr {
		return readMBR(r, size, boot[:])
	}
	return nil, errDiskUnsupported
}

func diskFilesystem(r io.ReaderAt, size int64) (string, error) {
	var boot [11]byte
	if size < int64(len(boot)) {
		return "", nil
	}
	if err := diskRead(r, boot[:], 0); err != nil {
		return "", err
	}
	switch string(boot[3:]) {
	case "NTFS    ":
		return "ntfs", nil
	case "-FVE-FS-":
		return "bitlocker", nil
	}
	if bytes.Equal(boot[:6], []byte{'L', 'U', 'K', 'S', 0xba, 0xbe}) {
		return "luks", nil
	}
	if size >= 1082 {
		var magic [2]byte
		if err := diskRead(r, magic[:], 1080); err != nil {
			return "", err
		}
		if u16(magic[:]) == 0xef53 {
			return "ext", nil
		}
	}
	return "", nil
}

func partitionRegion(index int, scheme string, first, last uint64, sector, size int64) (DiskPartition, error) {
	if first == 0 || last < first || last >= uint64(size/sector) {
		return DiskPartition{}, fmt.Errorf("%s partition %d: invalid sectors %d–%d", scheme, index, first, last)
	}
	return DiskPartition{Index: index, Scheme: scheme, StartLBA: first, EndLBA: last, SectorSize: sector,
		Offset: int64(first) * sector, Size: int64(last-first+1) * sector}, nil
}

func overlapsPartition(p DiskPartition, parts []DiskPartition) bool {
	for _, prev := range parts {
		if p.StartLBA <= prev.EndLBA && prev.StartLBA <= p.EndLBA {
			return true
		}
	}
	return false
}

func readGPT(r io.ReaderAt, size, sector int64) ([]DiskPartition, error) {
	parts, err := readGPTAt(r, size, sector, 1)
	if size < 3*sector || size%sector != 0 {
		return parts, errors.Join(err, errors.New("GPT image does not end on a complete sector"))
	}
	backup, backupErr := readGPTAt(r, size, sector, uint64(size/sector-1))
	if err != nil && len(parts) == 0 && (backupErr == nil || len(backup) != 0) {
		return backup, errors.Join(err, errors.New("using backup GPT"), backupErr)
	}
	if backupErr != nil {
		backupErr = fmt.Errorf("backup GPT: %w", backupErr)
	} else if err == nil {
		if len(parts) != len(backup) {
			backupErr = errors.New("GPT primary and backup partitions disagree")
		} else {
			for i := range parts {
				if parts[i] != backup[i] {
					backupErr = errors.New("GPT primary and backup partitions disagree")
					break
				}
			}
		}
	}
	return parts, errors.Join(err, backupErr)
}

func readGPTAt(r io.ReaderAt, size, sector int64, lba uint64) ([]DiskPartition, error) {
	block := make([]byte, sector)
	if err := diskRead(r, block, int64(lba)*sector); err != nil {
		return nil, fmt.Errorf("GPT header at LBA %d: %w", lba, err)
	}
	headerSize := u32(block[12:])
	if string(block[:8]) != "EFI PART" || headerSize < 92 || headerSize > uint32(sector) ||
		u32(block[8:])>>16 != 1 || u64(block[24:]) != lba {
		return nil, errors.New("invalid GPT header")
	}
	checksum := u32(block[16:])
	clear(block[16:20])
	if crc32.ChecksumIEEE(block[:headerSize]) != checksum {
		return nil, errors.New("GPT header checksum mismatch")
	}
	total := uint64(size / sector)
	first, last, table := u64(block[40:]), u64(block[48:]), u64(block[72:])
	alternate := u64(block[32:])
	entryCount, entrySize := uint64(u32(block[80:])), uint64(u32(block[84:]))
	tableBytes := entryCount * entrySize
	if first < 2 || last < first || last >= total-1 || (lba >= first && lba <= last) ||
		(lba == 1 && alternate != total-1) || (lba != 1 && alternate != 1) ||
		entryCount == 0 || entryCount > 4096 || entrySize < 128 || entrySize%128 != 0 || tableBytes > 16<<20 ||
		table < 2 || table >= total || tableBytes > (total-table)*uint64(sector) {
		return nil, errors.New("invalid GPT geometry or partition-entry table")
	}
	tableLast := table + (tableBytes-1)/uint64(sector)
	if (table <= last && tableLast >= first) || (table <= lba && tableLast >= lba) ||
		(table <= alternate && tableLast >= alternate) {
		return nil, errors.New("GPT partition entries overlap header or usable range")
	}
	entries := make([]byte, tableBytes)
	if err := diskRead(r, entries, int64(table)*sector); err != nil {
		return nil, fmt.Errorf("reading GPT partition entries: %w", err)
	}
	if crc32.ChecksumIEEE(entries) != u32(block[88:]) {
		return nil, errors.New("GPT partition entries checksum mismatch")
	}
	var parts []DiskPartition
	var problems error
	for i := range entryCount {
		b := entries[i*entrySize : (i+1)*entrySize]
		if allZero(b[:16]) {
			continue
		}
		lo, hi := u64(b[32:]), u64(b[40:])
		if lo < first || hi > last || hi < lo {
			problems = errors.Join(problems, fmt.Errorf("GPT partition %d is outside usable sectors", i+1))
			continue
		}
		p, err := partitionRegion(int(i+1), "gpt", lo, hi, sector, size)
		if err != nil {
			problems = errors.Join(problems, err)
			continue
		}
		if overlapsPartition(p, parts) {
			problems = errors.Join(problems, fmt.Errorf("GPT partition %d overlaps another partition", p.Index))
			continue
		}
		p.TypeGUID = fmt.Sprintf("%08X-%04X-%04X-%X-%X", u32(b), u16(b[4:]), u16(b[6:]), b[8:10], b[10:16])
		p.Name, _, _ = strings.Cut(decodeUTF16(b[56:128]), "\x00")
		parts = append(parts, p)
	}
	return parts, problems
}

func extendedMBR(typ byte) bool { return typ == 0x05 || typ == 0x0f || typ == 0x85 }

func readMBR(r io.ReaderAt, size int64, boot []byte) ([]DiskPartition, error) {
	var parts, extended []DiskPartition
	var problems error
	for i := range 4 {
		e := boot[446+i*16:]
		typ, first, count := e[4], uint64(u32(e[8:])), uint64(u32(e[12:]))
		if typ == 0 && first == 0 && count == 0 {
			continue
		}
		p, err := partitionRegion(i+1, "mbr", first, first+count-1, 512, size)
		if typ == 0 || count == 0 || err != nil || (e[0] != 0 && e[0] != 0x80) {
			problems = errors.Join(problems, fmt.Errorf("invalid MBR partition %d", i+1))
			continue
		}
		if overlapsPartition(p, parts) || overlapsPartition(p, extended) {
			problems = errors.Join(problems, fmt.Errorf("overlapping MBR partition %d", i+1))
			continue
		}
		p.TypeMBR = typ
		if extendedMBR(typ) {
			extended = append(extended, p)
		} else {
			parts = append(parts, p)
		}
	}
	next := 5
	for _, container := range extended {
		logical, err := readEBR(r, size, container, &next)
		parts = append(parts, logical...)
		problems = errors.Join(problems, err)
	}
	if len(parts) == 0 && problems == nil {
		return nil, errDiskUnsupported
	}
	return parts, problems
}

func readEBR(r io.ReaderAt, size int64, container DiskPartition, index *int) ([]DiskPartition, error) {
	var parts []DiskPartition
	base := container.StartLBA
	visited := map[uint64]bool{}
	for lba := base; ; {
		if lba < base || lba > container.EndLBA || visited[lba] || len(visited) >= 1024 {
			return parts, fmt.Errorf("invalid or cyclic EBR chain at LBA %d", lba)
		}
		visited[lba] = true
		var block [512]byte
		if err := diskRead(r, block[:], int64(lba)*512); err != nil {
			return parts, fmt.Errorf("EBR at LBA %d: %w", lba, err)
		}
		if u16(block[510:]) != 0xaa55 {
			return parts, fmt.Errorf("invalid EBR signature at LBA %d", lba)
		}
		e, link := block[446:462], block[462:478]
		first, count := uint64(u32(e[8:])), uint64(u32(e[12:]))
		if e[4] == 0 || extendedMBR(e[4]) || first == 0 || count == 0 ||
			lba+first+count-1 > container.EndLBA || !allZero(block[478:510]) {
			return parts, fmt.Errorf("invalid logical partition at EBR LBA %d", lba)
		}
		p, err := partitionRegion(*index, "mbr", lba+first, lba+first+count-1, 512, size)
		if err != nil || overlapsPartition(p, parts) {
			return parts, fmt.Errorf("invalid or overlapping logical partition at EBR LBA %d", lba)
		}
		p.TypeMBR = e[4]
		parts = append(parts, p)
		*index++
		if allZero(link) {
			return parts, nil
		}
		relative, length := uint64(u32(link[8:])), uint64(u32(link[12:]))
		if !extendedMBR(link[4]) || relative == 0 || length == 0 || relative > math.MaxUint32-length+1 ||
			base+relative+length-1 > container.EndLBA {
			return parts, fmt.Errorf("invalid EBR link at LBA %d", lba)
		}
		lba = base + relative
		for _, p := range parts {
			if lba >= p.StartLBA && lba <= p.EndLBA {
				return parts, fmt.Errorf("EBR link points into logical partition %d", p.Index)
			}
		}
	}
}
