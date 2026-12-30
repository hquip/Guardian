package forensics

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"guardian/collector/shared"
)

var mftFullScan atomic.Bool

// SetMFTFullScan 让执行痕迹扫描读完整个 $MFT，而不是默认的读取量与时间上限。
func SetMFTFullScan(on bool) { mftFullScan.Store(on) }

const (
	mftIOChunk       = 1 << 20
	mftFileIndexMask = uint64(1<<48 - 1)
)

// mftStream 把卷上分散的 $MFT 数据区呈现为一段连续数据。
type mftStream struct {
	volume  io.ReaderAt
	cluster int64
	record  int64
	size    int64
	runs    []mftRun
	// record0 是定位数据区时读到的记录 0 原始字节。
	record0 []byte
}

func (s *mftStream) ReadAt(p []byte, off int64) (int, error) {
	done := 0
	for done < len(p) && off < s.size {
		var logical int64
		found := false
		for _, run := range s.runs {
			length := run.clusters * s.cluster
			if off < logical+length {
				within := off - logical
				n := min(int64(len(p)-done), length-within, s.size-off)
				got, err := s.volume.ReadAt(p[done:done+int(n)], run.lcn*s.cluster+within)
				done += got
				off += int64(got)
				if int64(got) != n {
					if err == nil || err == io.EOF {
						err = io.ErrUnexpectedEOF
					}
					return done, err
				}
				found = true
				break
			}
			logical += length
		}
		if !found {
			return done, errors.New("$MFT 数据区映射不完整")
		}
	}
	if done < len(p) {
		return done, io.EOF
	}
	return done, nil
}

type ntfsAttr struct {
	kind     uint32
	name     string
	resident bool
	value    []byte // 常驻属性内容
	raw      []byte // 整个属性
	startVCN uint64
}

func ntfsAttributes(record []byte, first, used int) ([]ntfsAttr, bool) {
	var out []ntfsAttr
	for offset := first; offset+4 <= used; {
		attr := record[offset:used]
		kind := winLE.Uint32(attr)
		if kind == 0xffffffff {
			return out, true
		}
		if len(attr) < 24 {
			break
		}
		size := int(winLE.Uint32(attr[4:]))
		if size < 24 || size > len(attr) {
			break
		}
		attr = attr[:size]
		a := ntfsAttr{kind: kind, resident: attr[8] == 0, raw: attr}
		if n, off := int(attr[9]), int(winLE.Uint16(attr[10:])); n > 0 {
			if off+2*n > size {
				break
			}
			a.name = winUTF16(attr[off : off+2*n])
		}
		if a.resident {
			length, start := int64(winLE.Uint32(attr[16:])), int64(winLE.Uint16(attr[20:]))
			if start < 24 || start+length > int64(size) {
				break
			}
			a.value = attr[start : start+length]
		} else {
			if size < 64 {
				break
			}
			a.startVCN = winLE.Uint64(attr[16:])
		}
		out = append(out, a)
		offset += size
	}
	return out, false
}

func (a ntfsAttr) runs(totalClusters int64) []mftRun {
	offset := int(winLE.Uint16(a.raw[32:]))
	if offset < 64 || offset >= len(a.raw) {
		return nil
	}
	return parseMFTRuns(a.raw[offset:], totalClusters)
}

// openMFTStream 从 NTFS 卷（或卷镜像）的引导扇区定位完整的 $MFT，
// 包括记录 0 用 $ATTRIBUTE_LIST 延伸出去的数据区。
func openMFTStream(volume io.ReaderAt) (*mftStream, error) {
	return openMFTStreamWithin(volume, -1)
}

func openMFTStreamWithin(volume io.ReaderAt, limit int64) (*mftStream, error) {
	boot := make([]byte, 4096)
	if _, err := volume.ReadAt(boot, 0); err != nil {
		return nil, fmt.Errorf("读取引导扇区: %w", err)
	}
	if string(boot[3:11]) != "NTFS    " {
		return nil, errors.New("不是 NTFS 卷")
	}
	sector := int64(winLE.Uint16(boot[11:]))
	spc := int64(boot[13])
	if spc > 128 {
		spc = 1 << min(256-spc, 30)
	}
	if sector < 256 || sector > 4096 || sector&(sector-1) != 0 || spc <= 0 || spc&(spc-1) != 0 || spc > (2<<20)/sector {
		return nil, errors.New("NTFS 引导扇区参数无效")
	}
	cluster := sector * spc
	record := int64(int8(boot[64])) * cluster
	if v := int8(boot[64]); v < 0 {
		record = 1 << min(-int(v), 30)
	}
	sectors, lcn := winLE.Uint64(boot[40:]), winLE.Uint64(boot[48:])
	if record < 512 || record > 64<<10 || record&(record-1) != 0 || sectors == 0 || sectors > 1<<50 {
		return nil, errors.New("NTFS 引导扇区参数无效")
	}
	if limit >= 0 && sectors > uint64(limit/sector) {
		return nil, errors.New("NTFS 引导扇区声明的卷大小超出分区")
	}
	clusters := int64(sectors) * sector / cluster
	if lcn == 0 || lcn >= uint64(clusters) {
		return nil, errors.New("NTFS $MFT 起始簇无效")
	}
	s := &mftStream{volume: volume, cluster: cluster, record: record}
	first := make([]byte, max(record, 4096))
	if _, err := volume.ReadAt(first, int64(lcn)*cluster); err != nil {
		return nil, fmt.Errorf("读取 $MFT 记录 0: %w", err)
	}
	s.record0 = bytes.Clone(first[:record])
	base, head, used := prepareMFTRecord(first[:record], true)
	if base == nil {
		return nil, errors.New("$MFT 记录 0 损坏")
	}
	attrs, ok := ntfsAttributes(base, head, used)
	if !ok {
		return nil, errors.New("$MFT 记录 0 属性损坏")
	}
	var covered, dataSize int64
	extend := func(runs []mftRun) error {
		if len(runs) == 0 {
			return errors.New("$MFT 数据区映射无效")
		}
		for _, run := range runs {
			covered += run.clusters
		}
		s.runs = append(s.runs, runs...)
		if covered > clusters {
			return errors.New("$MFT 数据区超出卷大小")
		}
		return nil
	}
	var list *ntfsAttr
	for i, a := range attrs {
		switch {
		case a.kind == 0x20:
			list = &attrs[i]
		case a.kind == 0x80 && a.name == "" && !a.resident && a.startVCN == 0:
			dataSize = int64(winLE.Uint64(a.raw[48:]))
			if err := extend(mftDataRuns(first[:record], clusters)); err != nil {
				return nil, err
			}
		}
	}
	if dataSize <= 0 || len(s.runs) == 0 || dataSize%record != 0 || dataSize > clusters*cluster {
		return nil, errors.New("无法定位 $MFT 数据区")
	}
	if s.runs[0].lcn != int64(lcn) {
		return nil, errors.New("$MFT 首个数据区与引导扇区的起始簇不一致")
	}
	s.size = min(covered*cluster, dataSize)
	if list != nil {
		entries := list.value
		if !list.resident {
			size := int64(winLE.Uint64(list.raw[48:]))
			runs := list.runs(clusters)
			if size <= 0 || size > 1<<20 || len(runs) == 0 {
				return nil, errors.New("$MFT 属性列表无效")
			}
			buf := make([]byte, (size+4095)&^4095)
			ls := &mftStream{volume: volume, cluster: cluster, runs: runs}
			for _, run := range runs {
				ls.size += run.clusters * cluster
			}
			if n, err := ls.ReadAt(buf, 0); int64(n) < size {
				return nil, fmt.Errorf("读取 $MFT 属性列表: %w", err)
			}
			entries = buf[:size]
		}
		type extent struct{ vcn, ref uint64 }
		var extents []extent
		for len(entries) >= 26 {
			length := int(winLE.Uint16(entries[4:]))
			if length < 26 || length > len(entries) {
				break
			}
			if winLE.Uint32(entries) == 0x80 && entries[6] == 0 && winLE.Uint64(entries[8:]) != 0 {
				extents = append(extents, extent{winLE.Uint64(entries[8:]), winLE.Uint64(entries[16:])})
			}
			entries = entries[length:]
		}
		sort.Slice(extents, func(i, j int) bool { return extents[i].vcn < extents[j].vcn })
		for _, e := range extents {
			if int64(e.vcn) != covered {
				return nil, errors.New("$MFT 数据区映射不连续")
			}
			buf := make([]byte, record)
			if _, err := s.ReadAt(buf, int64(e.ref&mftFileIndexMask)*record); err != nil {
				return nil, fmt.Errorf("读取 $MFT 扩展记录: %w", err)
			}
			ext, head, used := prepareMFTRecord(buf, true)
			if ext == nil {
				return nil, errors.New("$MFT 扩展记录损坏")
			}
			attrs, _ := ntfsAttributes(ext, head, used)
			found := false
			for _, a := range attrs {
				if a.kind == 0x80 && a.name == "" && !a.resident && a.startVCN == e.vcn {
					if err := extend(a.runs(clusters)); err != nil {
						return nil, err
					}
					found = true
					break
				}
			}
			if !found {
				return nil, errors.New("$MFT 扩展记录缺少数据区")
			}
			s.size = min(covered*cluster, dataSize)
		}
	}
	if s.size != dataSize {
		return nil, fmt.Errorf("$MFT 数据区只映射到 %d / %d 字节", s.size, dataSize)
	}
	return s, nil
}

// WriteTo 按定位时的长度写出 $MFT。记录 0 用当时的快照：在线卷的表可能在导出期间增长，
// 重读的记录 0 会声明超出所写内容的长度。
func (s *mftStream) WriteTo(w io.Writer) (written int64, err error) {
	buf := make([]byte, mftIOChunk)
	for written < s.size {
		chunk := buf[:min(int64(len(buf)), s.size-written)]
		// 设备读取须按扇区对齐；记录大小不小于扇区，因此按记录取整即可。
		if _, err := s.ReadAt(chunk, written); err != nil {
			return written, fmt.Errorf("读取 $MFT 偏移 %d: %w", written, err)
		}
		if written == 0 {
			copy(chunk, s.record0)
		}
		if _, err := w.Write(chunk); err != nil {
			return written, err
		}
		written += int64(len(chunk))
	}
	return written, nil
}

// MFTExportResult 描述一次 $MFT 原始导出。
type MFTExportResult struct {
	Bytes      int64
	RecordSize int64
	Fragments  int
	SHA256     string
}

// MFTInventoryResult 按状态统计记录清单中的 FILE 记录槽位。
type MFTInventoryResult struct {
	Slots, InUse, Free, Extension, Empty, Corrupt int
	// Orphaned 父目录链无法还原的行数。
	Orphaned int
}

// createNew 拒绝覆盖已有文件；写入失败时改名为 .partial，避免被当成完整结果。
func createNew(path string, write func(io.Writer) error) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = write(f)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		if partial, renameErr := keepPartial(path); renameErr == nil {
			return fmt.Errorf("%w（不完整内容保留在 %s）", err, partial)
		}
	}
	return err
}

// keepPartial 把失败的输出改名为未被占用的 .partial 名称，保留以前失败时留下的内容。
func keepPartial(path string) (string, error) {
	name := path + ".partial"
	for i := 1; ; i++ {
		// Unix 上 rename 会直接覆盖目标，先独占创建以占住名称。
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			f.Close()
			return name, os.Rename(path, name)
		}
		if !errors.Is(err, os.ErrExist) || i >= 1000 {
			return "", err
		}
		name = fmt.Sprintf("%s.partial.%d", path, i)
	}
}

// ExportMFT 把卷（"C:"、设备路径或 NTFS 卷镜像）上的完整 $MFT 原样写入 outPath。
// 在线卷的导出不是时间点一致的快照。
func ExportMFT(volume, outPath string) (MFTExportResult, error) {
	source, err := openNTFSVolume(volume)
	if err != nil {
		return MFTExportResult{}, err
	}
	defer source.Close()
	stream, err := openMFTStream(source)
	if err != nil {
		return MFTExportResult{}, err
	}
	result := MFTExportResult{RecordSize: stream.record, Fragments: len(stream.runs)}
	err = createNew(outPath, func(w io.Writer) error {
		hash := sha256.New()
		var err error
		if result.Bytes, err = stream.WriteTo(io.MultiWriter(w, hash)); err != nil {
			return err
		}
		result.SHA256 = hex.EncodeToString(hash.Sum(nil))
		return nil
	})
	return result, err
}

type mftName struct {
	parent    uint64
	namespace byte
	name      string
	times     [4]uint64
}

type mftEntry struct {
	sequence, flags uint16
	base            uint64
	names           []mftName
	si              [4]uint64
	attributes      uint32
	hasSI, hasData  bool
	size            uint64
	streams         []string
	status          string
}

// parseMFTEntry 解析一个记录槽位；status 为 empty 的槽位从未使用过。
func parseMFTEntry(raw []byte) mftEntry {
	var e mftEntry
	switch {
	case string(raw[:4]) == "BAAD":
		e.status = "baad"
		return e
	case string(raw[:4]) != "FILE":
		e.status = "corrupt"
		if !slices.ContainsFunc(raw, func(b byte) bool { return b != 0 }) {
			e.status = "empty"
		}
		return e
	}
	record, first, used := prepareMFTRecord(raw, true)
	if record == nil {
		e.status = "corrupt"
		return e
	}
	e.sequence, e.flags, e.base = winLE.Uint16(record[16:]), winLE.Uint16(record[22:]), winLE.Uint64(record[32:])
	attrs, ok := ntfsAttributes(record, first, used)
	e.status = "ok"
	if !ok {
		e.status = "truncated"
	}
	for _, a := range attrs {
		switch {
		case a.kind == 0x10 && a.resident && len(a.value) >= 36:
			for i := range e.si {
				e.si[i] = winLE.Uint64(a.value[8*i:])
			}
			e.attributes, e.hasSI = winLE.Uint32(a.value[32:]), true
		case a.kind == 0x30 && a.resident && len(a.value) >= 66 && 66+2*int(a.value[64]) <= len(a.value):
			v := a.value
			n := mftName{parent: winLE.Uint64(v), namespace: v[65], name: winUTF16(v[66 : 66+2*int(v[64])])}
			for i := range n.times {
				n.times[i] = winLE.Uint64(v[8+8*i:])
			}
			e.names = append(e.names, n)
		case a.kind == 0x80 && (a.resident || a.startVCN == 0):
			if a.name != "" {
				e.streams = append(e.streams, a.name)
				continue
			}
			e.hasData = true
			if a.resident {
				e.size = uint64(len(a.value))
			} else {
				e.size = winLE.Uint64(a.raw[48:])
			}
		}
	}
	return e
}

func (e *mftEntry) merge(extension mftEntry) {
	e.names = append(e.names, extension.names...)
	e.streams = append(e.streams, extension.streams...)
	if extension.hasData {
		e.size, e.hasData = extension.size, true
	}
}

// mftRefMatches 判断引用是否仍指向该记录：删除记录会让序号加一，但内容保留。
func mftRefMatches(ref uint64, sequence, flags uint16) bool {
	want := uint16(ref >> 48)
	return want == 0 || sequence == want || flags&1 == 0 && sequence == want+1
}

func (e *mftEntry) primaryName() (mftName, bool) {
	rank := func(namespace byte) int {
		switch namespace {
		case 1, 3:
			return 0
		case 0:
			return 1
		}
		return 2
	}
	var best mftName
	found := false
	for _, n := range e.names {
		if !found || rank(n.namespace) < rank(best.namespace) {
			best, found = n, true
		}
	}
	return best, found
}

type mftDirectory struct {
	sequence, flags uint16
	name            mftName
}

func mftPath(dirs map[uint64]mftDirectory, name mftName) (string, bool) {
	parts := []string{name.name}
	ref := name.parent
	for depth := 0; depth < 512; depth++ {
		index := ref & mftFileIndexMask
		if index == 5 {
			slices.Reverse(parts)
			return `\` + strings.Join(parts, `\`), true
		}
		dir, ok := dirs[index]
		if !ok || !mftRefMatches(ref, dir.sequence, dir.flags) {
			break
		}
		parts = append(parts, dir.name.name)
		ref = dir.name.parent
	}
	slices.Reverse(parts)
	return `$Orphan\` + strings.Join(parts, `\`), false
}

func mftTime(v uint64) string {
	t, ok := shared.FiletimeUint64ToTime(v)
	if !ok {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05.0000000Z")
}

var mftInventoryHeader = []string{
	"record", "sequence", "status", "in_use", "directory", "base_record", "parent_record", "parent_sequence",
	"name", "path", "size", "file_attributes",
	"si_created_utc", "si_modified_utc", "si_record_changed_utc", "si_accessed_utc",
	"fn_created_utc", "fn_modified_utc", "fn_record_changed_utc", "fn_accessed_utc",
	"other_paths", "data_streams",
}

// csvText 让电子表格把来自磁盘的名称当作文本而不是公式。
func csvText(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// writeMFTInventory 为每个非空记录槽位输出一行。扩展记录单独成行，其属性同时并入基础记录。
func walkMFTRecords(mft io.ReaderAt, size, record int64, visit func(index uint64, e mftEntry)) error {
	buf := make([]byte, mftIOChunk)
	for off := int64(0); off < size; {
		chunk := buf[:min(int64(len(buf)), size-off)]
		n, err := mft.ReadAt(chunk, off)
		for i := int64(0); i+record <= int64(n); i += record {
			visit(uint64((off+i)/record), parseMFTEntry(chunk[i:i+record]))
		}
		if n < len(chunk) {
			if err == nil || err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return fmt.Errorf("读取 $MFT 偏移 %d: %w", off+int64(n), err)
		}
		off += int64(len(chunk))
	}
	return nil
}

func indexMFTNames(mft io.ReaderAt, size, record int64) (map[uint64]mftDirectory, map[uint64][]mftEntry, error) {
	dirs := make(map[uint64]mftDirectory)
	extensions := make(map[uint64][]mftEntry)
	dirExtensions := make(map[uint64][]mftEntry)
	// 第一遍收集目录名与扩展记录，父目录和扩展记录可能排在引用它们的记录之后。
	err := walkMFTRecords(mft, size, record, func(index uint64, e mftEntry) {
		switch {
		case e.status != "ok" && e.status != "truncated":
		case e.base != 0:
			base := e.base & mftFileIndexMask
			extensions[base] = append(extensions[base], e)
		case e.flags&2 != 0:
			name, _ := e.primaryName()
			dirs[index] = mftDirectory{e.sequence, e.flags, name}
		}
	})
	if err != nil {
		return dirs, extensions, err
	}
	for index, dir := range dirs {
		if dir.name.name == "" {
			dirExtensions[index] = extensions[index]
		}
	}
	for index, list := range dirExtensions {
		dir := dirs[index]
		for _, ext := range list {
			if name, ok := ext.primaryName(); ok && mftRefMatches(ext.base, dir.sequence, dir.flags) {
				dir.name = name
				dirs[index] = dir
				break
			}
		}
	}
	return dirs, extensions, nil
}

// MFTVolumeRecord is a named base record from an offline NTFS volume.
type MFTVolumeRecord struct {
	MFTRecordInfo
	Path  string
	Size  uint64
	Index uint64
}

// WalkNTFSVolumeMFT visits named base records, including inactive entries.
// The count includes readable metadata records; an error signals incomplete coverage.
func WalkNTFSVolumeMFT(volume io.ReaderAt, volumeSize int64, visit func(MFTVolumeRecord)) (int, error) {
	if volumeSize <= 0 {
		return 0, errors.New("invalid NTFS volume size")
	}
	stream, err := openMFTStreamWithin(io.NewSectionReader(volume, 0, volumeSize), volumeSize)
	if err != nil {
		return 0, err
	}
	dirs, extensions, indexErr := indexMFTNames(stream, stream.size, stream.record)
	valid, corrupt, firstCorrupt := 0, 0, uint64(0)
	readTime := func(ticks uint64) time.Time {
		t, _ := shared.FiletimeUint64ToTime(ticks)
		return t
	}
	err = walkMFTRecords(stream, stream.size, stream.record, func(index uint64, e mftEntry) {
		if e.status != "ok" && e.status != "empty" {
			if corrupt == 0 {
				firstCorrupt = index
			}
			corrupt++
		}
		if e.status != "ok" && e.status != "truncated" {
			return
		}
		valid++
		if index == 5 || e.base != 0 {
			return
		}
		for _, ext := range extensions[index] {
			if mftRefMatches(ext.base, e.sequence, e.flags) {
				e.merge(ext)
			}
		}
		name, ok := e.primaryName()
		if !ok {
			return
		}
		path, _ := mftPath(dirs, name)
		visit(MFTVolumeRecord{
			MFTRecordInfo: MFTRecordInfo{
				Filename: name.name, SICreated: readTime(e.si[0]), SIModified: readTime(e.si[1]),
				FNCreated: readTime(name.times[0]), FNModified: readTime(name.times[1]),
				InUse: e.flags&1 != 0, IsDir: e.flags&2 != 0,
			},
			Path: path, Size: e.size, Index: index,
		})
	})
	if err == nil {
		err = indexErr
	}
	if corrupt != 0 {
		err = errors.Join(err, fmt.Errorf("%d corrupt MFT records, first at index %d", corrupt, firstCorrupt))
	}
	return valid, err
}

func writeMFTInventory(mft io.ReaderAt, size, record int64, out io.Writer) (MFTInventoryResult, error) {
	var result MFTInventoryResult
	dirs, extensions, err := indexMFTNames(mft, size, record)
	if err != nil {
		return result, err
	}
	w := csv.NewWriter(out)
	if err := w.Write(mftInventoryHeader); err != nil {
		return result, err
	}
	number := func(v uint64) string { return strconv.FormatUint(v, 10) }
	err = walkMFTRecords(mft, size, record, func(index uint64, e mftEntry) {
		result.Slots++
		row := make([]string, len(mftInventoryHeader))
		row[0], row[2] = number(index), e.status
		switch e.status {
		case "empty":
			result.Empty++
			return
		case "corrupt", "baad":
			result.Corrupt++
			_ = w.Write(row)
			return
		case "truncated":
			result.Corrupt++
		}
		row[1] = number(uint64(e.sequence))
		row[3], row[4] = strconv.FormatBool(e.flags&1 != 0), strconv.FormatBool(e.flags&2 != 0)
		switch {
		case e.base != 0:
			result.Extension++
			row[5] = number(e.base & mftFileIndexMask)
		case e.flags&1 != 0:
			result.InUse++
		default:
			result.Free++
		}
		if e.base == 0 {
			for _, ext := range extensions[index] {
				if mftRefMatches(ext.base, e.sequence, e.flags) {
					e.merge(ext)
				}
			}
		}
		if name, ok := e.primaryName(); ok {
			path, complete := `\`, true
			if index != 5 {
				path, complete = mftPath(dirs, name)
			}
			if !complete {
				result.Orphaned++
			}
			row[6], row[7] = number(name.parent&mftFileIndexMask), number(name.parent>>48)
			row[8], row[9] = csvText(name.name), path
			for i, v := range name.times {
				row[16+i] = mftTime(v)
			}
			var others []string
			for _, other := range e.names {
				if other.namespace == 2 || other.parent == name.parent && other.name == name.name {
					continue
				}
				p, _ := mftPath(dirs, other)
				others = append(others, p)
			}
			row[20] = strings.Join(others, "|")
		}
		if e.hasData {
			row[10] = number(e.size)
		}
		if e.hasSI {
			row[11] = fmt.Sprintf("0x%08X", e.attributes)
			for i, v := range e.si {
				row[12+i] = mftTime(v)
			}
		}
		row[21] = csvText(strings.Join(e.streams, "|"))
		_ = w.Write(row)
	})
	if err != nil {
		return result, err
	}
	w.Flush()
	return result, w.Error()
}

// declaredMFTSize 返回原始 $MFT 记录 0 声明的数据长度。
func declaredMFTSize(mft io.ReaderAt, record int64) (int64, error) {
	buf := make([]byte, record)
	if _, err := mft.ReadAt(buf, 0); err != nil && err != io.EOF {
		return 0, err
	}
	base, head, used := prepareMFTRecord(buf, true)
	if base != nil {
		attrs, _ := ntfsAttributes(base, head, used)
		for _, a := range attrs {
			if a.kind == 0x80 && a.name == "" && !a.resident && a.startVCN == 0 {
				return int64(winLE.Uint64(a.raw[48:])), nil
			}
		}
	}
	return 0, errors.New("原始 $MFT 记录 0 损坏，无法确认文件是否完整")
}

// ExportMFTInventory 生成全部 $MFT 记录的 CSV 清单。source 可以是卷、NTFS 卷镜像，
// 或 ExportMFT 导出的原始 $MFT 文件。
func ExportMFTInventory(source, outPath string) (MFTInventoryResult, error) {
	var result MFTInventoryResult
	volume, err := openNTFSVolume(source)
	if err != nil {
		return result, err
	}
	defer volume.Close()
	head := make([]byte, 4096)
	if _, err := volume.ReadAt(head, 0); err != nil && err != io.EOF {
		return result, err
	}
	var mft io.ReaderAt = volume
	var size, record int64
	if string(head[:4]) == "FILE" {
		info, err := os.Stat(source)
		if err != nil {
			return result, err
		}
		size, record = info.Size(), int64(winLE.Uint32(head[28:]))
		if record < 512 || record > 64<<10 || record&(record-1) != 0 || size%record != 0 {
			return result, errors.New("不是完整的原始 $MFT 文件（记录大小与文件长度不符）")
		}
		declared, err := declaredMFTSize(volume, record)
		if err != nil {
			return result, err
		}
		if size < declared {
			return result, fmt.Errorf("原始 $MFT 文件不完整：记录 0 声明 %d 字节，文件只有 %d 字节", declared, size)
		}
	} else {
		stream, err := openMFTStream(volume)
		if err != nil {
			return result, err
		}
		mft, size, record = stream, stream.size, stream.record
	}
	err = createNew(outPath, func(w io.Writer) error {
		result, err = writeMFTInventory(mft, size, record, w)
		return err
	})
	return result, err
}
