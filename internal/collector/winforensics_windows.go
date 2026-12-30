//go:build windows

package collector

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	winArtifactFileLimit  = 8 << 20
	winArtifactTimeFormat = "2006-01-02 15:04:05"
)

var errWinArtifactLimit = errors.New("读取超过采集上限")

func init() {
	fallback := decodeLNKANSI
	decodeLNKANSI = func(data []byte) string {
		if len(data) == 0 {
			return ""
		}
		text := make([]uint16, len(data))
		n, err := windows.MultiByteToWideChar(0, 0, &data[0], int32(len(data)), &text[0], int32(len(text)))
		if err != nil || n == 0 {
			return fallback(data)
		}
		return windows.UTF16ToString(text[:n])
	}
}

func windowsForensicsRoot() string {
	if root := os.Getenv("SystemRoot"); filepath.VolumeName(root) != "" {
		return root
	}
	return `C:\Windows`
}

func windowsForensicsDrive() string { return filepath.VolumeName(windowsForensicsRoot()) }

func readWinArtifact(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err == nil && int64(len(b)) > max {
		return nil, errWinArtifactLimit
	}
	return b, err
}

func recordWinArtifactError(src SourceScope, path string, err error) {
	switch {
	case errors.Is(err, windows.ERROR_SHARING_VIOLATION), errors.Is(err, windows.ERROR_LOCK_VIOLATION), errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD):
		src.NoPermission(path, err.Error())
	case errors.Is(err, windows.ERROR_NOT_SUPPORTED), errors.Is(err, windows.ERROR_INVALID_FUNCTION):
		src.MissingDep(path, err.Error())
	case errors.Is(err, windows.ERROR_JOURNAL_NOT_ACTIVE), errors.Is(err, windows.ERROR_JOURNAL_DELETE_IN_PROGRESS):
		src.NotFound(path, err.Error())
	default:
		if !src.RecordFileErr(path, err, "") {
			src.HitLimit(path, 0, err.Error())
		}
	}
}

func collectShimCache() []ExecArtifactItem {
	src := SourceFor(DimExecArtifacts, "ShimCache")
	const path = `SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache`
	const source = `HKLM\` + path + `\AppCompatCache`
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		recordWinArtifactError(src, source, err)
		return nil
	}
	defer key.Close()
	data, _, err := key.GetBinaryValue("AppCompatCache")
	if err != nil {
		recordWinArtifactError(src, source, err)
		return nil
	}
	if len(data) < 4 || winLE.Uint32(data) != 0xbadc0fee &&
		!strings.Contains(string(data), "10ts") && !strings.Contains(string(data), "00ts") {
		src.HitLimit(source, 0, "无可识别的 AppCompatCache 格式或记录")
		return nil
	}
	items := ParseShimCache(data)
	src.Read(source, len(items), "仅输出可疑路径和工具")
	return items
}

var prefetchNTDLL = windows.NewLazySystemDLL("ntdll.dll")
var prefetchGetWorkspace = prefetchNTDLL.NewProc("RtlGetCompressionWorkSpaceSize")
var prefetchDecompress = prefetchNTDLL.NewProc("RtlDecompressBufferEx")

func decompressPrefetchMAM(data []byte) ([]byte, bool) {
	info, _ := ParsePrefetch("", data)
	if !info.Compressed || len(data) < 9 || prefetchGetWorkspace.Find() != nil || prefetchDecompress.Find() != nil {
		return nil, false
	}
	const format = 4
	size := winLE.Uint32(data[4:])
	start := 8
	if data[3]&0x80 != 0 {
		start = 12
	}
	if size == 0 || size > winArtifactFileLimit || len(data) <= start {
		return nil, false
	}
	var workspace, fragment, written uint32
	code, _, _ := prefetchGetWorkspace.Call(format, uintptr(unsafe.Pointer(&workspace)), uintptr(unsafe.Pointer(&fragment)))
	if int32(code) < 0 || fragment > winArtifactFileLimit {
		return nil, false
	}
	work := make([]byte, max(1, fragment))
	out := make([]byte, size)
	code, _, _ = prefetchDecompress.Call(format, uintptr(unsafe.Pointer(&out[0])), uintptr(size),
		uintptr(unsafe.Pointer(&data[start])), uintptr(len(data)-start), uintptr(unsafe.Pointer(&written)), uintptr(unsafe.Pointer(&work[0])))
	if int32(code) < 0 || written != size {
		return nil, false
	}
	return out, true
}

func windowsForensicsUsers(src SourceScope) []string {
	root := filepath.Join(windowsForensicsDrive()+`\`, "Users")
	files, err := os.ReadDir(root)
	if err != nil {
		recordWinArtifactError(src, root, err)
	}
	var users []string
	for _, f := range files {
		if f.IsDir() && !strings.EqualFold(f.Name(), "Default") && !strings.EqualFold(f.Name(), "Default User") {
			users = append(users, filepath.Join(root, f.Name()))
		}
	}
	return users
}

func readWinArtifactDir(src SourceScope, dir string, limit int, match func(string) bool, parse func(name, mt string, data []byte) bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		recordWinArtifactError(src, dir, err)
		return
	}
	read, attempted := 0, 0
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !match(entry.Name()) {
			continue
		}
		if attempted == limit {
			src.HitLimit(dir, read, "达到目录文件数上限")
			return
		}
		attempted++
		path := filepath.Join(dir, entry.Name())
		data, err := readWinArtifact(path, winArtifactFileLimit)
		if err != nil {
			recordWinArtifactError(src, path, err)
			continue
		}
		if !parse(entry.Name(), winArtifactModTime(entry), data) {
			src.HitLimit(path, 0, "文件已读取，但格式不支持、损坏或未能解压")
			continue
		}
		read++
	}
	if attempted == 0 {
		src.NotFound(dir, "目录中未发现相应取证文件")
	} else if read > 0 {
		src.Read(dir, read, "已解析文件数；单文件失败单独列出")
	}
}

type winWalkState struct {
	visited, count int
	limit          bool
}

func walkWinArtifacts(src SourceScope, dir string, maxEntries int, visit func(string, fs.DirEntry) (int, error)) {
	var state winWalkState
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			recordWinArtifactError(src, path, err)
			if path == dir {
				return fs.SkipAll
			}
			return nil
		}
		state.visited++
		if state.visited > maxEntries {
			state.limit = true
			return fs.SkipAll
		}
		if entry.Type().IsRegular() {
			n, err := visit(path, entry)
			if err != nil {
				recordWinArtifactError(src, path, err)
			}
			state.count += n
		}
		return nil
	})
	if err != nil {
		recordWinArtifactError(src, dir, err)
	} else if state.limit {
		src.HitLimit(dir, state.count, "达到目录遍历上限")
	} else if state.visited > 0 {
		src.Read(dir, state.count, "已检查目录；单文件失败单独列出")
	}
}

func collectZoneIdentifiers() []ExecArtifactItem {
	src := SourceFor(DimExecArtifacts, "Zone.Identifier")
	var out []ExecArtifactItem
	scan := func(dir string) {
		walkWinArtifacts(src, dir, 3000, func(path string, e fs.DirEntry) (int, error) {
			data, err := readWinArtifact(path+":Zone.Identifier", 16<<10)
			if errors.Is(err, os.ErrNotExist) {
				return 0, nil
			}
			if err != nil {
				return 0, err
			}
			content := string(data)
			if len(data) >= 2 && winLE.Uint16(data) == 0xfeff {
				content = winUTF16(data[2:])
			}
			mt := winArtifactModTime(e)
			if it, ok := ParseZoneIdentifier(path, content, mt); ok {
				if it.RiskLevel != RiskInfo {
					out = append(out, it)
				}
				return 1, nil
			}
			return 0, errors.New("无法解析 Zone.Identifier")
		})
	}
	for _, user := range windowsForensicsUsers(src) {
		if strings.EqualFold(filepath.Base(user), "Public") {
			scan(user)
			continue
		}
		for _, sub := range []string{"Downloads", "Desktop", `AppData\Local\Temp`} {
			scan(filepath.Join(user, sub))
		}
	}
	scan(filepath.Join(windowsForensicsRoot(), "Temp"))
	return out
}

func winArtifactModTime(e fs.DirEntry) string {
	if info, err := e.Info(); err == nil {
		return info.ModTime().Format(winArtifactTimeFormat)
	}
	return ""
}

func openWinForensicsFile(path string, access uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, 0, 0)
}

type winUSNReadInput struct {
	start                              uint64
	reasonMask, returnOnlyOnClose      uint32
	timeout, bytesToWaitFor, journalID uint64
	minMajor, maxMajor                 uint16
	_                                  [4]byte
}

func (in *winUSNReadInput) size(queryBytes uint32) uint32 {
	if queryBytes == 56 {
		return uint32(unsafe.Offsetof(in.minMajor))
	}
	return uint32(unsafe.Sizeof(*in))
}

func makeWinUSNReadBuffer() []byte {
	words := make([]uint64, winUSNReadBuffer/8)
	return unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), winUSNReadBuffer)
}

func collectUSNJournal() []ExecArtifactItem {
	src := SourceFor(DimExecArtifacts, "USN日志")
	path := `\\.\` + windowsForensicsDrive()
	handle, err := openWinForensicsFile(path, windows.GENERIC_READ)
	if err != nil {
		recordWinArtifactError(src, path, err)
		return nil
	}
	defer windows.CloseHandle(handle)
	const queryUSN, readUSN = 0x000900f4, 0x000900bb
	var header [80]byte
	var n uint32
	if err := windows.DeviceIoControl(handle, queryUSN, nil, 0, &header[0], uint32(len(header)), &n, nil); err != nil {
		recordWinArtifactError(src, path, err)
		return nil
	}
	if n < 56 {
		src.HitLimit(path, 0, "USN 日志头不完整")
		return nil
	}
	first, end := winLE.Uint64(header[8:]), winLE.Uint64(header[16:])
	var out []ExecArtifactItem
	count := 0
	limit := ""
	in := winUSNReadInput{reasonMask: 0xffffffff, journalID: winLE.Uint64(header[:]), minMajor: 2, maxMajor: 3}
	inputSize := in.size(n)
	start := recentUSNStart(first, end)
	// FSCTL_READ_USN_JOURNAL uses METHOD_NEITHER and validates buffer alignment.
	buf := makeWinUSNReadBuffer()
	deadline := time.Now().Add(15 * time.Second)
	current := start
	for bytesRead := 0; current < end; {
		if bytesRead >= winUSNReadBudget || time.Now().After(deadline) {
			limit = "达到 USN 日志的读取时间/字节上限"
			break
		}
		in.start = current
		if err := windows.DeviceIoControl(handle, readUSN, (*byte)(unsafe.Pointer(&in)), inputSize, &buf[0], uint32(len(buf)), &n, nil); err != nil {
			if current == start && start != first && errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
				// An aligned offset may still be rejected; retry at the tail,
				// not at the oldest records where the byte budget can run out.
				const block = 4096
				tail := (end - 1) &^ uint64(block-1)
				if tail > start {
					start, current = tail, tail
					continue
				}
			}
			recordWinArtifactError(src, path, err)
			return out
		}
		if n < 8 || winLE.Uint64(buf) <= current {
			limit = "USN 日志不完整或不能继续读取"
			break
		}
		current = winLE.Uint64(buf)
		bytesRead += int(n)
		items, got, valid := parseUSNRecords(buf[8:n])
		out = append(out, items...)
		count += got
		if !valid {
			limit = "USN 日志记录格式不完整"
			break
		}
	}
	if limit != "" {
		src.HitLimit(path, count, fmt.Sprintf("%s；未到达查询时的日志末尾（%#x / %#x）", limit, current, end))
	} else if start > first {
		src.HitLimit(path, count, fmt.Sprintf("仅采集最近的记录；已到达查询时的日志末尾（%#x）", end))
	} else {
		src.Read(path, count, "NTFS USN v2/v3 记录")
	}
	return out
}

const mftFileIndexMask = uint64(1<<48 - 1)

func readMFTFileRecord(volume windows.Handle, index uint64, buf []byte) ([]byte, error) {
	const getFileRecord = 0x00090068
	var in [8]byte
	winLE.PutUint64(in[:], index)
	var n uint32
	if err := windows.DeviceIoControl(volume, getFileRecord, &in[0], uint32(len(in)), &buf[0], uint32(len(buf)), &n, nil); err != nil {
		return nil, err
	}
	if n < 12 || winLE.Uint64(buf)&mftFileIndexMask != index&mftFileIndexMask || winLE.Uint32(buf[8:]) > n-12 {
		return nil, errors.New("未返回请求的 NTFS FILE 记录")
	}
	return buf[12 : 12+winLE.Uint32(buf[8:])], nil
}

func collectMFTVolume(src SourceScope, path string, volume windows.Handle) mftVolumeScan {
	var data [96]byte
	var n uint32
	if err := windows.DeviceIoControl(volume, windows.FSCTL_GET_NTFS_VOLUME_DATA, nil, 0, &data[0], uint32(len(data)), &n, nil); err != nil {
		recordWinArtifactError(src, path, err)
		return mftVolumeScan{}
	}
	if n < uint32(len(data)) {
		src.HitLimit(path, 0, "NTFS 卷信息不完整")
		return mftVolumeScan{}
	}
	sector, cluster, record := int64(winLE.Uint32(data[40:])), int64(winLE.Uint32(data[44:])), int64(winLE.Uint32(data[48:]))
	clusters, length, firstLCN := int64(winLE.Uint64(data[16:])), int64(winLE.Uint64(data[56:])), int64(winLE.Uint64(data[64:]))
	if sector < 512 || sector&(sector-1) != 0 || cluster < sector || cluster&(cluster-1) != 0 || cluster > 2<<20 ||
		record < sector || record > 64<<10 || record&(record-1) != 0 || clusters <= 0 || clusters > (1<<63-1)/cluster ||
		length <= 0 || length > clusters*cluster || length%record != 0 {
		src.HitLimit(path, 0, "NTFS 卷或 FILE 记录大小无效")
		return mftVolumeScan{}
	}
	base, err := readMFTFileRecord(volume, 0, make([]byte, record+16))
	if err != nil {
		recordWinArtifactError(src, path, err)
		return mftVolumeScan{}
	}
	runs := mftDataRuns(base, clusters)
	if len(runs) == 0 || runs[0].lcn != firstLCN {
		src.HitLimit(path, 0, "无法定位 $MFT 数据区")
		return mftVolumeScan{}
	}
	// FSCTL_GET_NTFS_FILE_RECORD skips free slots; read mapped clusters to examine deleted records.
	const byteBudget = 64 << 20
	block := max(cluster, 256<<10)
	alignment := uintptr(max(sector, 4096))
	buf := make([]byte, block+int64(alignment))
	skip := int64(-uintptr(unsafe.Pointer(&buf[0])) & (alignment - 1))
	buf = buf[skip : skip+block]
	var tail []byte
	var scan mftVolumeScan
	left := min(length, byteBudget)
	deadline := time.Now().Add(15 * time.Second)
runsLoop:
	for _, run := range runs {
		for offset, end := run.lcn*cluster, (run.lcn+run.clusters)*cluster; offset < end && left > 0; {
			if time.Now().After(deadline) {
				break runsLoop
			}
			if _, err := windows.Seek(volume, offset, io.SeekStart); err != nil {
				recordWinArtifactError(src, path, err)
				return scan
			}
			size := min(block, end-offset, (left+cluster-1)&^(cluster-1))
			got, err := windows.Read(volume, buf[:size])
			if err != nil {
				recordWinArtifactError(src, path, err)
				return scan
			}
			if int64(got) != size {
				src.HitLimit(path, int(scan.scanned), "$MFT 数据区读取不完整")
				return scan
			}
			consumed := min(left, size)
			b := buf[:consumed]
			if len(tail) != 0 {
				b = append(tail, b...)
			}
			for int64(len(b)) >= record {
				if info, ok := parseMFTRecord(b[:record], true); ok {
					scan.addFinding(info, winLE.Uint16(b[16:]))
				}
				scan.scanned++
				b = b[record:]
			}
			tail = append(tail[:0], b...)
			left -= consumed
			offset += size
		}
	}
	if scan.scanned < uint64(length/record) {
		src.HitLimit(path, int(scan.scanned), "$MFT 卷扫描达到读取或时间上限，或基础记录未映射全部数据区")
	} else {
		src.Read(path, int(scan.scanned), "$MFT 卷 FILE 记录槽位（包括空闲槽位）")
	}
	return scan
}

func collectMFTCheck() []ExecArtifactItem {
	src := SourceFor(DimExecArtifacts, "$MFT")
	path := `\\.\` + windowsForensicsDrive()
	volume, err := openWinForensicsFile(path, windows.GENERIC_READ)
	if err != nil {
		recordWinArtifactError(src, path, err)
		return nil
	}
	defer windows.CloseHandle(volume)
	result := collectMFTVolume(src, path, volume)
	buf := make([]byte, (64<<10)+16)
	var volumeSerial uint32
	root := windows.StringToUTF16(windowsForensicsDrive() + `\`)
	if err := windows.GetVolumeInformation(&root[0], nil, 0, &volumeSerial, nil, nil, nil, 0); err != nil {
		recordWinArtifactError(src, path, err)
		return result.items
	}
	seen := map[uint64]bool{}
	scan := func(dir string) {
		walkWinArtifacts(src, dir, 1500, func(path string, _ fs.DirEntry) (int, error) {
			if !winExecutable(path) {
				return 0, nil
			}
			file, err := openWinForensicsFile(path, windows.FILE_READ_ATTRIBUTES)
			if err != nil {
				return 0, err
			}
			var meta windows.ByHandleFileInformation
			err = windows.GetFileInformationByHandle(file, &meta)
			windows.CloseHandle(file)
			if err != nil {
				return 0, err
			}
			if meta.VolumeSerialNumber != volumeSerial {
				return 0, nil
			}
			index := uint64(meta.FileIndexHigh)<<32 | uint64(meta.FileIndexLow)
			if seen[index] {
				return 0, nil
			}
			if result.enrichFinding(index, path) {
				seen[index] = true
				return 1, nil
			}
			if index&mftFileIndexMask < result.scanned {
				return 0, nil
			}
			seen[index] = true
			raw, err := readMFTFileRecord(volume, index, buf)
			if err != nil {
				return 0, err
			}
			info, ok := ParseMFTRecord(raw)
			if !ok {
				return 0, errors.New("无法解析 NTFS FILE 记录")
			}
			if it, ok := DetectMFTTimestomp(info); ok {
				it.Detail = fmt.Sprintf("%s；%s", path, it.Detail)
				result.items = append(result.items, it)
			}
			return 1, nil
		})
	}
	for _, dir := range []string{filepath.Join(windowsForensicsRoot(), "Temp"), filepath.Join(windowsForensicsRoot(), "System32")} {
		scan(dir)
	}
	for _, user := range windowsForensicsUsers(src) {
		if !strings.EqualFold(filepath.Base(user), "Public") {
			scan(filepath.Join(user, `AppData\Local\Temp`))
		}
	}
	return result.items
}
