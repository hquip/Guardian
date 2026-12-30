package forensics

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	winEventRoot   = "SYSTEM\\CurrentControlSet\\Services\\EventLog"
	winChannelRoot = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels"
	winServiceRoot = "SYSTEM\\CurrentControlSet\\Services"
)

func walkWindowsLogRegistry(root string, src model.SourceScope, visit func(string, registry.Key)) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, root, registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY)
	if err != nil {
		if !errors.Is(err, registry.ErrNotExist) {
			recordDiscoveryError(src, "HKLM\\"+root, "Windows 日志配置", err)
		}
		return
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		recordDiscoveryError(src, "HKLM\\"+root, "Windows 日志配置", err)
		return
	}
	for _, name := range names {
		if shared.ScanAborted() {
			break
		}
		entry, err := registry.OpenKey(k, name, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
		if err == nil {
			visit(name, entry)
			entry.Close()
		} else if !errors.Is(err, registry.ErrNotExist) {
			recordDiscoveryError(src, "HKLM\\"+root+"\\"+name, "Windows 日志配置", err)
		}
	}
}

func windowsRegistryLogValue(key registry.Key, value, origin string, src model.SourceScope) string {
	s, _, err := key.GetStringValue(value)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		recordDiscoveryError(src, origin+" "+value, "Windows 日志配置", err)
	}
	return s
}

func windowsSystemRoot() string {
	if root := os.Getenv("SystemRoot"); root != "" {
		return root
	}
	return "C:\\Windows"
}

func windowsDefaultEventLog(path, systemRoot string) bool {
	standard := filepath.Join(systemRoot, "System32", "winevt", "Logs")
	if !strings.EqualFold(filepath.Dir(path), standard) {
		return false
	}
	switch strings.ToLower(filepath.Base(path)) {
	case "security.evtx", "system.evtx", "microsoft-windows-powershell%4operational.evtx":
		return true
	}
	return false
}

func defaultPlatformDiscoveredLog(path string) bool {
	return windowsDefaultEventLog(path, windowsSystemRoot())
}

func windowsRegisteredEventLog(path, origin, systemRoot string) (DiscoveredLog, bool) {
	path = windowsLogPath(path, "")
	if path == "" || !strings.EqualFold(filepath.Ext(path), ".evtx") || windowsDefaultEventLog(path, systemRoot) {
		return DiscoveredLog{}, false
	}
	return DiscoveredLog{Path: path, Origin: origin, Hint: "evtx"}, true
}

func windowsServiceLogs(stdout, stderr, appDirectory, origin string, stat func(string) (os.FileInfo, error)) []DiscoveredLog {
	systemDir := filepath.Join(windowsSystemRoot(), "System32")
	var logs []DiscoveredLog
	for _, value := range []string{stdout, stderr} {
		path := windowsLogPath(value, "")
		if path == "" {
			path = windowsLogPath(value, systemDir)
			if path == "" {
				continue
			}
			if fallback := windowsLogPath(value, appDirectory); fallback != "" && !strings.EqualFold(path, fallback) {
				if _, err := stat(path); errors.Is(err, os.ErrNotExist) {
					if info, err := stat(fallback); (err == nil && info.Mode().IsRegular()) || (err != nil && !errors.Is(err, os.ErrNotExist)) {
						path = fallback
					}
				}
			}
		}
		logs = append(logs, DiscoveredLog{Path: path, Origin: origin, Hint: "app"})
	}
	return logs
}

func discoverWindowsRegistryLogs(src model.SourceScope) []DiscoveredLog {
	var logs []DiscoveredLog
	systemRoot := windowsSystemRoot()
	readEventLog := func(key registry.Key, value, origin string) {
		if log, ok := windowsRegisteredEventLog(windowsRegistryLogValue(key, value, origin, src), origin, systemRoot); ok {
			logs = append(logs, log)
		}
	}
	walkWindowsLogRegistry(winEventRoot, src, func(name string, key registry.Key) {
		readEventLog(key, "File", "HKLM\\"+winEventRoot+"\\"+name)
	})
	walkWindowsLogRegistry(winChannelRoot, src, func(name string, key registry.Key) {
		origin := "HKLM\\" + winChannelRoot + "\\" + name
		for _, value := range []string{"File", "LogFileName"} {
			readEventLog(key, value, origin)
		}
		logging, err := registry.OpenKey(key, "Logging", registry.QUERY_VALUE)
		if err == nil {
			defer logging.Close()
			for _, value := range []string{"File", "LogFileName"} {
				readEventLog(logging, value, origin+"\\Logging")
			}
		} else if !errors.Is(err, registry.ErrNotExist) {
			recordDiscoveryError(src, origin+"\\Logging", "Windows 日志配置", err)
		}
	})
	walkWindowsLogRegistry(winServiceRoot, src, func(name string, key registry.Key) {
		origin := "HKLM\\" + winServiceRoot + "\\" + name + "\\Parameters"
		params, err := registry.OpenKey(key, "Parameters", registry.QUERY_VALUE)
		if err != nil {
			if !errors.Is(err, registry.ErrNotExist) {
				recordDiscoveryError(src, origin, "Windows 服务日志配置", err)
			}
			return
		}
		defer params.Close()
		value := func(name string) string { return windowsRegistryLogValue(params, name, origin, src) }
		logs = append(logs, windowsServiceLogs(value("AppStdout"), value("AppStderr"), value("AppDirectory"), origin, os.Stat)...)
	})
	return logs
}

func readWindowsLogConfig(path string, src model.SourceScope) ([]byte, bool) {
	const limit = 1 << 20
	f, err := openDiscoveredLog(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			recordDiscoveryError(src, path, "日志配置", err)
		}
		return nil, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		recordDiscoveryError(src, path, "日志配置", err)
		return nil, false
	}
	if len(data) > limit {
		src.HitLimit(path, 0, "日志配置超过大小上限")
		return nil, false
	}
	return data, true
}

func parseWindowsDockerRoot(data []byte, fallback string) (string, error) {
	var cfg struct {
		Root string `json:"data-root"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return fallback, err
	}
	if root := windowsLogPath(cfg.Root, ""); root != "" {
		return root, nil
	}
	return fallback, nil
}

func discoverWindowsContainerLogs(src model.SourceScope) []DiscoveredLog {
	data := os.Getenv("ProgramData")
	if data == "" {
		data = "C:\\ProgramData"
	}
	root := filepath.Join(data, "docker")
	config := filepath.Join(root, "config", "daemon.json")
	if raw, ok := readWindowsLogConfig(config, src); ok {
		var err error
		if root, err = parseWindowsDockerRoot(raw, root); err != nil {
			src.Record(config, model.SourceUnsupported, 0, "无法解析 Docker 日志路径配置")
		}
	}
	dir := filepath.Join(root, "containers")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			recordDiscoveryError(src, dir, config, err)
		}
		return nil
	}
	var logs []DiscoveredLog
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		containerDir := filepath.Join(dir, entry.Name())
		children, err := os.ReadDir(containerDir)
		if err != nil {
			recordDiscoveryError(src, containerDir, config, err)
			continue
		}
		for _, child := range children {
			if !child.IsDir() && strings.HasSuffix(strings.ToLower(child.Name()), "-json.log") {
				logs = append(logs, DiscoveredLog{Path: filepath.Join(containerDir, child.Name()), Origin: config, Hint: "container"})
			}
		}
	}
	return logs
}

func collectNativeDiscoveredLog(log DiscoveredLog, cutoff time.Time, src model.SourceScope) ([]model.EventLogItem, bool) {
	if !strings.EqualFold(filepath.Ext(log.Path), ".evtx") {
		return nil, false
	}
	f, err := openDiscoveredLog(log.Path)
	if err != nil {
		if errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			src.NoPermission(log.Path, "事件文件被独占（来源: "+log.Origin+"）")
		} else {
			recordDiscoveryError(src, log.Path, log.Origin, err)
		}
		return nil, true
	}
	var magic [8]byte
	_, err = io.ReadFull(f, magic[:])
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		recordDiscoveryError(src, log.Path, log.Origin, err)
		return nil, true
	}
	if !bytes.Equal(magic[:], []byte("ElfFile\x00")) {
		recordUnknownLog(src, log)
		return nil, true
	}
	return readDiscoveredWindowsEvents(log, cutoff, src), true
}

const discoveredEVTXPathEnv = "GUARDIAN_EVTX_PATH"

type discoveredWindowsEvent struct {
	rawWinEvent
	ProviderName     string
	Level            int
	LevelDisplayName string
	ScriptTextLength int
}

func (e discoveredWindowsEvent) auditEvent() (rawWinEvent, bool) {
	if e.ID == 104 && !strings.EqualFold(e.ProviderName, "Microsoft-Windows-Eventlog") && !strings.EqualFold(e.Channel, "System") {
		return rawWinEvent{}, false
	}
	if e.ID == psEventScriptBlock && e.Data != nil {
		level := e.Level
		if level == 0 && strings.EqualFold(e.LevelDisplayName, "Warning") {
			level = psLevelWarning
		}
		e.Data[psFieldLevel] = strconv.Itoa(level)
		e.Data[psFieldTextLen] = strconv.Itoa(e.ScriptTextLength)
	}
	return e.rawWinEvent, true
}

func discoveredWindowsEventScript(cutoff time.Time, maxRecords int) string {
	ids := []int{104, 4732, 4738, 4742, 4648, 4672, 4662, 4663, 4656, 5145, 5140, 4765, 4766, 5136, 4624, 4625, 4688, psEventScriptBlock}
	for id := range winEventMeta {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	idStrings := make([]string, len(ids))
	for i, id := range ids {
		idStrings[i] = strconv.Itoa(id)
	}
	cutoffFilter := ""
	if !cutoff.IsZero() {
		cutoffFilter = fmt.Sprintf("; StartTime=[DateTimeOffset]::FromUnixTimeSeconds(%d).LocalDateTime", cutoff.Unix())
	}
	var filters strings.Builder
	fmt.Fprintf(&filters, "$path=$env:%s\n$max=%d\n$filters=@(\n", discoveredEVTXPathEnv, maxRecords)
	for chunk := range slices.Chunk(idStrings, 12) {
		fmt.Fprintf(&filters, "    @{Path=$path; Id=@(%s)%s}\n", strings.Join(chunk, ","), cutoffFilter)
	}
	filters.WriteString(")\n")
	return filters.String() + fmt.Sprintf(`
$query=@{Failure=$null}
$r=ReadSource $path {
    $(foreach($filter in $filters){
        try {
            Get-WinEvent -FilterHashtable $filter -MaxEvents ($max+1) -ErrorAction Stop
        } catch {
            $empty = ($_.FullyQualifiedErrorId -eq 'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand' -and $_.Exception -isnot [System.Diagnostics.Eventing.Reader.EventLogException])
            if(-not $empty -and -not $query.Failure){ $query.Failure=$_ }
        }
    }) | Sort-Object TimeCreated,RecordId -Descending | Select-Object -First ($max+1) | ForEach-Object {
        $e=$_
        $d=@{}
        $scriptLength=0
        try{
            $x=[xml]$e.ToXml()
            foreach($n in $x.Event.EventData.Data){
                if($n.Name){
                    $v=[string]$n.'#text'
                    $limit=4096
                    if($e.Id -eq %d -and $n.Name -eq '%s'){
                        $scriptLength=$v.Length
                        $limit=%d
                    }
                    $d[[string]$n.Name]=$v.Substring(0,[Math]::Min($limit,$v.Length))
                }
            }
        }catch{}
        $m=''
        try{
            $v=[string]$e.Message
            $m=$v.Substring(0,[Math]::Min(512,$v.Length))
        }catch{}
        [pscustomobject]@{time=$e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'); id=[int]$e.Id; channel=$e.LogName; msg=$m; data=$d; ProviderName=$e.ProviderName; Level=[int]$e.Level; LevelDisplayName=$e.LevelDisplayName; ScriptTextLength=$scriptLength}
    }
}
if($query.Failure){
    $r.State='unavailable'
    if((SourceError $query.Failure) -eq 'denied'){ $r.State='denied' }
    $r.Detail=$query.Failure.FullyQualifiedErrorId
} elseif($r.State -notin 'read','denied') {
    $r.State='unavailable'
}
$json = ConvertTo-Json -InputObject @($r) -Compress -Depth 6`, psEventScriptBlock, psFieldScriptText, psScriptTextLimit)
}

func recordDiscoveredWindowsEventSource(src model.SourceScope, result shared.WinSourceResult[discoveredWindowsEvent]) {
	if result.State == "unavailable" {
		src.Record(result.Source, model.SourceUnavailable, max(result.Count, len(result.Rows)), result.Detail)
		return
	}
	shared.RecordWinExtSource(src, result)
}

func readDiscoveredWindowsEvents(log DiscoveredLog, cutoff time.Time, src model.SourceScope) []model.EventLogItem {
	const maxRecords = 500
	script := discoveredWindowsEventScript(cutoff, maxRecords)
	results := shared.ReadWinExtSources[discoveredWindowsEvent](src, []string{log.Path}, script, 15*time.Second, discoveredEVTXPathEnv+"="+log.Path)
	var out []model.EventLogItem
	for _, result := range results {
		result.Detail = strings.TrimSpace(result.Detail + " 格式: EVTX; 来源: " + log.Origin)
		if len(result.Rows) > maxRecords {
			result.Rows = result.Rows[:maxRecords]
			if result.State == "read" {
				result.State = "incomplete"
			}
			result.Detail += "；仅分析最新事件"
		}
		recordDiscoveredWindowsEventSource(src, result)
		noEvents := func() []model.EventLogItem { return nil }
		noNotice := func(int) (model.EventLogItem, bool) { return model.EventLogItem{}, false }
		rows := make([]rawWinEvent, 0, len(result.Rows))
		for _, row := range result.Rows {
			if event, ok := row.auditEvent(); ok {
				rows = append(rows, event)
			}
		}
		out = append(out, collectEventLogs(rows, noEvents, noEvents, noEvents, noNotice)...)
		for _, row := range result.Rows {
			if signal := discoveredLogSignal(row.Msg); signal != "" {
				out = append(out, discoveredLogEvent(log, row.Time, "可疑日志特征", signal, 40))
				break
			}
		}
	}
	return out
}
