package forensics

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"guardian/collector/shared"
	"guardian/model"
)

func discoverPlatformLogs(src model.SourceScope) []DiscoveredLog {
	logs := discoverWindowsRegistryLogs(src)
	logs = append(logs, discoverWindowsContainerLogs(src)...)
	logs = append(logs, discoverWindowsCommandLineLogs(src)...)
	return append(logs, discoverWindowsOpenLogs(src)...)
}

func windowsLogPath(path, base string) string {
	path = strings.Trim(strings.TrimSpace(path), "\"")
	if strings.HasPrefix(strings.ToLower(path), "\\systemroot\\") {
		path = "%SystemRoot%" + path[len("\\SystemRoot"):]
	}
	if strings.Contains(path, "%") {
		if v, err := registry.ExpandString(path); err == nil {
			path = v
		}
	}
	path = strings.ReplaceAll(path, "/", "\\")
	if strings.HasPrefix(path, "\\\\?\\") {
		path = path[len("\\\\?\\"):]
		if !filepath.IsAbs(path) {
			return ""
		}
	}
	if path == "" || strings.ContainsAny(path, "\x00\r\n*?") || strings.HasPrefix(path, "\\") {
		return ""
	}
	if !filepath.IsAbs(path) && base != "" && filepath.IsLocal(path) {
		if localBase := windowsLogPath(base, ""); localBase != "" {
			path = filepath.Join(localBase, path)
		}
	}
	if !filepath.IsAbs(path) {
		return ""
	}
	return filepath.Clean(path)
}

func parseWindowsLogCommandLine(commandLine, origin string) []DiscoveredLog {
	args, err := windows.DecomposeCommandLine(commandLine)
	if err != nil {
		return nil
	}
	var logs []DiscoveredLog
	for i := 1; i < len(args); i++ {
		key, value, equals := strings.Cut(args[i], "=")
		key = strings.ToLower(key)
		switch key {
		case "-dlogging.file.name", "-dlogging.file.path", "--log-file", "--logfile", "-logfile", "--log":
			if !equals && !strings.HasPrefix(key, "-d") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
				value = args[i]
			}
			if path := windowsLogPath(value, ""); path != "" {
				if key == "-dlogging.file.path" {
					path = filepath.Join(path, "spring.log")
				}
				logs = append(logs, DiscoveredLog{Path: path, Origin: origin, Hint: "app"})
			}
		}
	}
	return logs
}

func discoverWindowsCommandLineLogs(src model.SourceScope) []DiscoveredLog {
	const source = "Win32_Process CommandLine"
	const script = `
$results=@(ReadSource 'Win32_Process CommandLine' {
    Get-CimInstance -ClassName Win32_Process | ForEach-Object {
        if($_.CommandLine -match '(?i)-Dlogging[.]file[.]|--log(?:[ -]|file|=)|-logfile') {
            [pscustomobject]@{PID=$_.ProcessId; CommandLine=$_.CommandLine}
        }
    }
})
$json = ConvertTo-Json -InputObject $results -Compress -Depth 5`
	type process struct {
		PID         uint32
		CommandLine string
	}
	var logs []DiscoveredLog
	for _, result := range shared.ReadWinExtSources[process](src, []string{source}, script, 15*time.Second) {
		shared.RecordWinExtSource(src, result)
		for _, proc := range result.Rows {
			if proc.PID != uint32(os.Getpid()) {
				logs = append(logs, parseWindowsLogCommandLine(proc.CommandLine, fmt.Sprintf("Win32_Process PID=%d", proc.PID))...)
			}
		}
	}
	return logs
}

type windowsSystemHandle struct {
	object, pid, handle  uintptr
	access               uint32
	trace, objectType    uint16
	attributes, reserved uint32
}

type windowsHandleHeader struct {
	count, reserved uintptr
}

func windowsHandleTable() ([]windowsSystemHandle, error) {
	const maxBuffer = 64 << 20
	headerSize := unsafe.Sizeof(windowsHandleHeader{})
	entrySize := unsafe.Sizeof(windowsSystemHandle{})
	for size := uint32(256 << 10); size <= maxBuffer; {
		buffer := make([]byte, size)
		var needed uint32
		err := windows.NtQuerySystemInformation(windows.SystemExtendedHandleInformation, unsafe.Pointer(&buffer[0]), size, &needed)
		if errors.Is(err, windows.STATUS_INFO_LENGTH_MISMATCH) {
			size = max(2*size, needed)
			continue
		}
		if err != nil {
			return nil, err
		}
		if uintptr(needed) < headerSize || needed > size {
			return nil, fmt.Errorf("无效的系统句柄表长度：%d", needed)
		}
		header := (*windowsHandleHeader)(unsafe.Pointer(&buffer[0]))
		if header.count == 0 {
			return nil, nil
		}
		if header.count > (uintptr(needed)-headerSize)/entrySize {
			return nil, fmt.Errorf("无效的系统句柄数：%d", header.count)
		}
		return unsafe.Slice((*windowsSystemHandle)(unsafe.Pointer(&buffer[headerSize])), int(header.count)), nil
	}
	return nil, fmt.Errorf("系统句柄表超过 %d MiB", maxBuffer>>20)
}

func windowsHandleDenied(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) ||
		errors.Is(err, windows.STATUS_ACCESS_DENIED)
}

func discoverWindowsOpenLogs(src model.SourceScope) []DiscoveredLog {
	const source = "Windows 进程文件句柄"
	exe, err := os.Executable()
	if err != nil {
		recordDiscoveryError(src, source, "文件类型探针", err)
		return nil
	}
	probe, err := os.Open(exe)
	if err != nil {
		recordDiscoveryError(src, source, "文件类型探针", err)
		return nil
	}
	defer probe.Close()
	self, probeHandle := uintptr(os.Getpid()), probe.Fd()
	table, err := windowsHandleTable()
	if err != nil {
		if windowsHandleDenied(err) {
			src.NoPermission(source, err.Error())
		} else {
			src.Unavailable(source, err.Error())
		}
		return nil
	}
	var fileType uint16
	for _, entry := range table {
		if entry.pid == self && entry.handle == probeHandle {
			fileType = entry.objectType
			break
		}
	}
	if fileType == 0 {
		src.Unavailable(source, "无法识别文件句柄类型")
		return nil
	}
	var logs []DiscoveredLog
	processes := make(map[uintptr]windows.Handle)
	defer func() {
		for _, handle := range processes {
			if handle != 0 {
				windows.CloseHandle(handle)
			}
		}
	}()
	denied := make(map[uintptr]bool)
	seen := make(map[string]bool)
	for _, entry := range table {
		if shared.ScanAborted() {
			break
		}
		if entry.pid == self || entry.pid == 0 || entry.objectType != fileType ||
			entry.access&(windows.FILE_WRITE_DATA|windows.FILE_APPEND_DATA) == 0 {
			continue
		}
		process, found := processes[entry.pid]
		if !found {
			process, err = windows.OpenProcess(windows.PROCESS_DUP_HANDLE, false, uint32(entry.pid))
			processes[entry.pid] = process
			if windowsHandleDenied(err) {
				denied[entry.pid] = true
			}
		}
		if process == 0 {
			continue
		}
		path, err := windowsOpenLogPath(process, windows.Handle(entry.handle))
		if windowsHandleDenied(err) {
			denied[entry.pid] = true
		}
		key := strings.ToLower(path)
		if !windowsLooksLikeLog(path) || seen[key] {
			continue
		}
		seen[key] = true
		logs = append(logs, DiscoveredLog{Path: path, Origin: fmt.Sprintf("Windows PID=%d 文件句柄", entry.pid), Hint: "unknown"})
	}
	if len(denied) != 0 {
		src.NoPermission(source, fmt.Sprintf("%d 个进程的文件句柄无法完整检查", len(denied)))
	}
	return logs
}

func windowsOpenLogPath(process, handle windows.Handle) (string, error) {
	var duplicate windows.Handle
	if err := windows.DuplicateHandle(process, handle, windows.CurrentProcess(), &duplicate, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return "", err
	}
	defer windows.CloseHandle(duplicate)
	kind, err := windows.GetFileType(duplicate)
	if err != nil || kind != windows.FILE_TYPE_DISK {
		return "", err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(duplicate, &info); err != nil {
		return "", err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return "", nil
	}
	const fileNameOpened = 8
	buffer := make([]uint16, 260)
	for {
		n, err := windows.GetFinalPathNameByHandle(duplicate, &buffer[0], uint32(len(buffer)), fileNameOpened)
		if err != nil {
			return "", err
		}
		if n < uint32(len(buffer)) {
			return windowsLogPath(windows.UTF16ToString(buffer[:n]), ""), nil
		}
		if n > 32768 {
			return "", fmt.Errorf("文件路径超过 Windows 上限")
		}
		buffer = make([]uint16, n+1)
	}
}

func windowsLooksLikeLog(path string) bool {
	low := strings.ToLower(filepath.ToSlash(path))
	switch filepath.Ext(low) {
	case ".log", ".out", ".err", ".evtx":
		return true
	}
	return strings.Contains(low, "/logs/") || strings.Contains(low, "/log/")
}

func expandDiscoveredLog(log DiscoveredLog, _ model.SourceScope) []DiscoveredLog {
	return []DiscoveredLog{log}
}
