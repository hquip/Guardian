package email

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"unicode/utf16"
)

var ole2Magic = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}

const (
	ole2FreeSect   = 0xFFFFFFFF
	ole2EndOfChain = 0xFFFFFFFE
	ole2FatSect    = 0xFFFFFFFD
	ole2DifSect    = 0xFFFFFFFC
	ole2NoStream   = 0xFFFFFFFF

	ole2ObjStorage = 1
	ole2ObjStream  = 2
	ole2ObjRoot    = 5

	ole2MaxStreamBytes = 16 << 20
	ole2MaxDirEntries  = 8192
	ole2MaxSectors     = 131072
)

var (
	errNotOLE2     = errors.New("not an OLE2 compound file")
	errCorruptOLE2 = errors.New("corrupt OLE2 compound file")
)

// OLE2Entry represents a single storage or stream inside a Compound File Binary container.
type OLE2Entry struct {
	ID        int
	Name      string
	Path      string
	Type      byte
	StartSect uint32
	Size      uint64
	LeftID    uint32
	RightID   uint32
	ChildID   uint32
}

// OLE2 is a read-only pure-Go parser for Microsoft Compound File Binary Format (MS-CFB),
// used by Outlook .msg files, legacy Office .doc/.xls/.ppt files, and OOXML vbaProject.bin.
type OLE2 struct {
	data             []byte
	sectorSize       int
	miniSectorSize   int
	miniStreamCutoff uint32
	fat              []uint32
	miniFAT          []uint32
	miniStream       []byte
	entries          []OLE2Entry
}

// IsOLE2 reports whether data starts with the OLE2/CFBF magic signature.
func IsOLE2(data []byte) bool {
	return len(data) >= len(ole2Magic) && bytes.Equal(data[:len(ole2Magic)], ole2Magic)
}

// OpenOLE2 parses an OLE2/CFBF binary buffer.
func OpenOLE2(data []byte) (*OLE2, error) {
	if !IsOLE2(data) {
		return nil, errNotOLE2
	}
	if len(data) < 512 {
		return nil, errCorruptOLE2
	}

	majorVer := binary.LittleEndian.Uint16(data[26:28])
	sectorShift := binary.LittleEndian.Uint16(data[30:32])
	miniShift := binary.LittleEndian.Uint16(data[32:34])
	if sectorShift < 9 || sectorShift > 12 || miniShift < 6 || miniShift > sectorShift {
		return nil, errCorruptOLE2
	}
	sectorSize := 1 << sectorShift
	miniSectorSize := 1 << miniShift
	if len(data) < sectorSize {
		return nil, errCorruptOLE2
	}

	numFATSectors := binary.LittleEndian.Uint32(data[44:48])
	firstDirSect := binary.LittleEndian.Uint32(data[48:52])
	miniCutoff := binary.LittleEndian.Uint32(data[56:60])
	firstMiniFATSect := binary.LittleEndian.Uint32(data[60:64])
	numMiniFATSectors := binary.LittleEndian.Uint32(data[64:68])
	firstDIFATSect := binary.LittleEndian.Uint32(data[68:72])
	numDIFATSectors := binary.LittleEndian.Uint32(data[72:76])

	o := &OLE2{
		data:             data,
		sectorSize:       sectorSize,
		miniSectorSize:   miniSectorSize,
		miniStreamCutoff: miniCutoff,
	}

	// Collect FAT sector numbers from the 109 inline DIFAT entries in the header.
	var fatSects []uint32
	for i := 0; i < 109; i++ {
		s := binary.LittleEndian.Uint32(data[76+i*4 : 80+i*4])
		if s == ole2FreeSect || s == ole2EndOfChain {
			continue
		}
		fatSects = append(fatSects, s)
	}

	// Follow DIFAT chain if present, bounded by ole2MaxSectors.
	intsPerSect := sectorSize / 4
	maxFATSects := (ole2MaxSectors + intsPerSect - 1) / intsPerSect
	difSect := firstDIFATSect
	seenDIF := make(map[uint32]bool)
	entriesPerSect := intsPerSect - 1
	for i := uint32(0); i < numDIFATSectors && difSect != ole2EndOfChain && difSect != ole2FreeSect && len(fatSects) < maxFATSects; i++ {
		if seenDIF[difSect] {
			break
		}
		seenDIF[difSect] = true
		buf, ok := o.sectorBytes(difSect)
		if !ok {
			break
		}
		for j := 0; j < entriesPerSect && len(fatSects) < maxFATSects; j++ {
			s := binary.LittleEndian.Uint32(buf[j*4 : j*4+4])
			if s != ole2FreeSect && s != ole2EndOfChain {
				fatSects = append(fatSects, s)
			}
		}
		difSect = binary.LittleEndian.Uint32(buf[entriesPerSect*4 : entriesPerSect*4+4])
	}
	if numFATSectors > 0 && uint32(len(fatSects)) > numFATSectors {
		fatSects = fatSects[:numFATSectors]
	}
	if len(fatSects) > maxFATSects {
		fatSects = fatSects[:maxFATSects]
	}

	// Build FAT table within ole2MaxSectors budget.
	capHint := len(fatSects) * intsPerSect
	if capHint > ole2MaxSectors {
		capHint = ole2MaxSectors
	}
	o.fat = make([]uint32, 0, capHint)
	for _, s := range fatSects {
		buf, ok := o.sectorBytes(s)
		if !ok {
			return nil, errCorruptOLE2
		}
		for j := 0; j < intsPerSect && len(o.fat) < ole2MaxSectors; j++ {
			o.fat = append(o.fat, binary.LittleEndian.Uint32(buf[j*4:j*4+4]))
		}
		if len(o.fat) >= ole2MaxSectors {
			break
		}
	}
	if len(o.fat) == 0 {
		return nil, errCorruptOLE2
	}

	// Read directory stream.
	dirBytes, err := o.readRegularChain(firstDirSect, ole2MaxDirEntries*128)
	if err != nil || len(dirBytes) < 128 {
		return nil, errCorruptOLE2
	}
	count := len(dirBytes) / 128
	if count > ole2MaxDirEntries {
		count = ole2MaxDirEntries
	}
	o.entries = make([]OLE2Entry, count)
	for i := 0; i < count; i++ {
		rec := dirBytes[i*128 : (i+1)*128]
		nameLen := int(binary.LittleEndian.Uint16(rec[64:66]))
		if nameLen > 64 {
			nameLen = 64
		}
		name := decodeUTF16LE(rec[:nameLen])
		objType := rec[66]
		leftID := binary.LittleEndian.Uint32(rec[68:72])
		rightID := binary.LittleEndian.Uint32(rec[72:76])
		childID := binary.LittleEndian.Uint32(rec[76:80])
		startSect := binary.LittleEndian.Uint32(rec[116:120])
		var size uint64
		if majorVer >= 4 {
			size = binary.LittleEndian.Uint64(rec[120:128])
		} else {
			size = uint64(binary.LittleEndian.Uint32(rec[120:124]))
		}
		o.entries[i] = OLE2Entry{
			ID:        i,
			Name:      name,
			Type:      objType,
			StartSect: startSect,
			Size:      size,
			LeftID:    leftID,
			RightID:   rightID,
			ChildID:   childID,
		}
	}

	// Assign hierarchical paths by traversing the red-black sibling trees from Root.
	if len(o.entries) > 0 && o.entries[0].Type == ole2ObjRoot {
		o.entries[0].Path = ""
		visited := make(map[int]bool, len(o.entries))
		o.walkDirTree(int(o.entries[0].ChildID), "", visited)

		// Load MiniStream from Root entry if present.
		root := o.entries[0]
		if root.StartSect != ole2EndOfChain && root.StartSect != ole2FreeSect && root.Size > 0 {
			limit := int(root.Size)
			if limit > ole2MaxStreamBytes {
				limit = ole2MaxStreamBytes
			}
			if ms, err := o.readRegularChain(root.StartSect, limit); err == nil {
				if uint64(len(ms)) > root.Size {
					ms = ms[:root.Size]
				}
				o.miniStream = ms
			}
		}
	}

	// Load MiniFAT if present.
	if numMiniFATSectors > 0 && firstMiniFATSect != ole2EndOfChain && firstMiniFATSect != ole2FreeSect {
		limit := int(numMiniFATSectors) * sectorSize
		if limit > ole2MaxStreamBytes {
			limit = ole2MaxStreamBytes
		}
		if mfBytes, err := o.readRegularChain(firstMiniFATSect, limit); err == nil {
			n := len(mfBytes) / 4
			o.miniFAT = make([]uint32, n)
			for i := 0; i < n; i++ {
				o.miniFAT[i] = binary.LittleEndian.Uint32(mfBytes[i*4 : i*4+4])
			}
		}
	}

	return o, nil
}

func (o *OLE2) walkDirTree(id int, prefix string, visited map[int]bool) {
	if id < 0 || id >= len(o.entries) || uint32(id) == ole2NoStream || visited[id] {
		return
	}
	visited[id] = true
	e := &o.entries[id]
	if e.Type != 0 {
		if prefix == "" {
			e.Path = e.Name
		} else {
			e.Path = prefix + "/" + e.Name
		}
		if e.Type == ole2ObjStorage && e.ChildID != ole2NoStream {
			o.walkDirTree(int(e.ChildID), e.Path, visited)
		}
	}
	if e.LeftID != ole2NoStream {
		o.walkDirTree(int(e.LeftID), prefix, visited)
	}
	if e.RightID != ole2NoStream {
		o.walkDirTree(int(e.RightID), prefix, visited)
	}
}

func (o *OLE2) sectorBytes(sect uint32) ([]byte, bool) {
	off := int64(sect+1) * int64(o.sectorSize)
	if off < 0 || off+int64(o.sectorSize) > int64(len(o.data)) {
		return nil, false
	}
	return o.data[off : off+int64(o.sectorSize)], true
}

func (o *OLE2) readRegularChain(start uint32, maxBytes int) ([]byte, error) {
	if start == ole2EndOfChain || start == ole2FreeSect {
		return nil, nil
	}
	var out bytes.Buffer
	seen := make(map[uint32]bool)
	cur := start
	for cur != ole2EndOfChain && cur != ole2FreeSect {
		if int(cur) >= len(o.fat) || seen[cur] {
			break
		}
		seen[cur] = true
		buf, ok := o.sectorBytes(cur)
		if !ok {
			break
		}
		if maxBytes > 0 && out.Len()+len(buf) > maxBytes {
			out.Write(buf[:maxBytes-out.Len()])
			break
		}
		out.Write(buf)
		cur = o.fat[cur]
	}
	return out.Bytes(), nil
}

func (o *OLE2) readMiniChain(start uint32, maxBytes int) ([]byte, error) {
	if start == ole2EndOfChain || start == ole2FreeSect || len(o.miniStream) == 0 {
		return nil, nil
	}
	var out bytes.Buffer
	seen := make(map[uint32]bool)
	cur := start
	for cur != ole2EndOfChain && cur != ole2FreeSect {
		if int(cur) >= len(o.miniFAT) || seen[cur] {
			break
		}
		seen[cur] = true
		off := int(cur) * o.miniSectorSize
		if off < 0 || off+o.miniSectorSize > len(o.miniStream) {
			break
		}
		buf := o.miniStream[off : off+o.miniSectorSize]
		if maxBytes > 0 && out.Len()+len(buf) > maxBytes {
			out.Write(buf[:maxBytes-out.Len()])
			break
		}
		out.Write(buf)
		cur = o.miniFAT[cur]
	}
	return out.Bytes(), nil
}

// Entries returns all parsed directory entries with non-empty paths.
func (o *OLE2) Entries() []OLE2Entry {
	var out []OLE2Entry
	for _, e := range o.entries {
		if e.Type == ole2ObjStorage || e.Type == ole2ObjStream {
			if e.Path != "" {
				out = append(out, e)
			}
		}
	}
	return out
}

// ReadStream reads the contents of a stream entry (capped at ole2MaxStreamBytes).
func (o *OLE2) ReadStream(e OLE2Entry) ([]byte, error) {
	if e.Type != ole2ObjStream || e.Size == 0 {
		return nil, nil
	}
	limit := int(e.Size)
	if limit > ole2MaxStreamBytes {
		limit = ole2MaxStreamBytes
	}
	var raw []byte
	var err error
	if e.Size < uint64(o.miniStreamCutoff) && len(o.miniStream) > 0 && len(o.miniFAT) > 0 {
		raw, err = o.readMiniChain(e.StartSect, limit)
	} else {
		raw, err = o.readRegularChain(e.StartSect, limit)
	}
	if err != nil {
		return nil, err
	}
	if len(raw) > limit {
		raw = raw[:limit]
	}
	return raw, nil
}

// FindStream returns the first stream whose path matches target case-insensitively.
func (o *OLE2) FindStream(path string) (OLE2Entry, bool) {
	low := strings.ToLower(path)
	for _, e := range o.entries {
		if e.Type == ole2ObjStream && strings.ToLower(e.Path) == low {
			return e, true
		}
	}
	return OLE2Entry{}, false
}

func decodeUTF16LE(b []byte) string {
	n := len(b) / 2
	if n == 0 {
		return ""
	}
	u16 := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		v := binary.LittleEndian.Uint16(b[i*2 : i*2+2])
		if v == 0 {
			break
		}
		u16 = append(u16, v)
	}
	return string(utf16.Decode(u16))
}
