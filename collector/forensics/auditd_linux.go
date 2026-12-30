//go:build linux

package forensics

import (
	"bufio"
	"compress/bzip2"
	"compress/gzip"
	"container/heap"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
	"guardian/rules"
)

const auditDir = "/var/log/audit"
const auditMaxEvents = 40000

var (
	auditID        = regexp.MustCompile(`audit\(([0-9]+)(?:\.([0-9]{1,9}))?:([0-9]+)\)`)
	auditField     = regexp.MustCompile(`([\w\[\]]+)=("[^"]*"|[^\s]+)`)
	auditArg       = regexp.MustCompile(`^a([0-9]+)(?:\[([0-9]+)\])?$`)
	auditAddUserOp = regexp.MustCompile(`(?:^|[\s'])op=(?:"(?:add-user|adding user)"|(?:add-user|adding user))(?:\s+\w+=|'?\s*$)`)
)

type auditEvent struct {
	id                   string
	at                   time.Time
	serial               uint64
	metadata, user       map[string]string
	args                 map[int]map[int]string
	paths                map[int]string
	cwd, title, userType string
	exec                 bool
	addsUser             bool
}

func (e *auditEvent) newerThan(other *auditEvent) bool {
	if !e.at.Equal(other.at) {
		return e.at.After(other.at)
	}
	if e.serial != other.serial {
		return e.serial > other.serial
	}
	return e.id < other.id
}

type auditEventHeap []*auditEvent

func (h auditEventHeap) Len() int           { return len(h) }
func (h auditEventHeap) Less(i, j int) bool { return h[j].newerThan(h[i]) }
func (h auditEventHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *auditEventHeap) Push(e any)        { *h = append(*h, e.(*auditEvent)) }
func (h *auditEventHeap) Pop() any {
	n := len(*h) - 1
	e := (*h)[n]
	(*h)[n] = nil
	*h = (*h)[:n]
	return e
}

func CollectionFileError(scope model.SourceScope, path string, err error) {
	if !scope.RecordFileErr(path, err, "") {
		scope.HitLimit(path, 0, "未完整读取: "+err.Error())
	}
}

func auditLogPaths(dir string, scope model.SourceScope) []string {
	return auditLogFilePaths(filepath.Join(dir, "audit.log"), "", scope)
}

func auditLogFilePaths(base, origin string, scope model.SourceScope) []string {
	dir := filepath.Dir(base)
	name := filepath.Base(base)
	paths := []string{base}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if origin == "" {
			CollectionFileError(scope, dir, err)
		} else {
			recordDiscoveryError(scope, dir, origin, err)
		}
		return paths
	}
	rotated := 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), name+".") && !entry.IsDir() {
			paths = append(paths, filepath.Join(dir, entry.Name()))
			rotated++
		}
	}
	if origin == "" {
		if rotated == 0 {
			scope.NotFound(base+".*", "没有轮转日志")
		} else {
			scope.Read(base+".*", rotated, "已枚举轮转日志")
		}
	}
	sort.SliceStable(paths[1:], func(i, j int) bool {
		n := func(path string) int {
			rotation := strings.TrimPrefix(path, base+".")
			if ext := filepath.Ext(rotation); auditCompression(ext) {
				rotation = strings.TrimSuffix(rotation, ext)
			}
			v, err := strconv.Atoi(rotation)
			if err != nil {
				return int(^uint(0) >> 1)
			}
			return v
		}
		return n(paths[i+1]) < n(paths[j+1])
	})
	return paths
}

func ReadAuditEvents(dir string, cutoff time.Time, scope model.SourceScope) []*auditEvent {
	paths := auditLogPaths(dir, scope)
	logs := make([]DiscoveredLog, 0, len(paths))
	for _, path := range paths {
		logs = append(logs, DiscoveredLog{Path: path})
	}
	return readAuditEvents(logs, cutoff, scope)
}

func readAuditEvents(logs []DiscoveredLog, cutoff time.Time, scope model.SourceScope) []*auditEvent {
	const maxFiles, maxBytes, maxTotalBytes = 32, 32 << 20, 128 << 20
	events := map[string]*auditEvent{}
	var newest auditEventHeap
	remaining := int64(maxTotalBytes)
	for i, log := range logs {
		path := log.Path
		detail := ""
		if log.Origin != "" {
			detail = "格式: Auditd; 来源: " + log.Origin
		}
		if i >= maxFiles || remaining == 0 {
			scope.HitLimit(path, 0, strings.TrimSpace("审计日志文件数或总解压字节数上限 "+detail))
			continue
		}
		eventLimit, recognized := false, false
		n, used, limited, err := readAuditFile(log.openPath(), min(maxBytes, remaining), func(line string) bool {
			var host string
			if !strings.HasPrefix(line, "type=") {
				node, rest, ok := strings.Cut(line, " type=")
				if !ok || !strings.HasPrefix(node, "node=") {
					return true
				}
				host, line = node+" ", "type="+rest
			}
			recordType, _, _ := strings.Cut(strings.TrimPrefix(line, "type="), " ")
			switch recordType {
			case "SYSCALL", "EXECVE", "CWD", "PATH", "PROCTITLE", "USER_AUTH", "USER_LOGIN", "USER_CMD", "ADD_USER":
			default:
				if log.Origin != "" && !recognized {
					recognized = auditID.MatchString(line)
				}
				return true
			}
			id := auditID.FindStringSubmatch(line)
			if id == nil {
				return true
			}
			recognized = true
			sec, err := strconv.ParseInt(id[1], 10, 64)
			if err != nil {
				return true
			}
			ns, _ := strconv.ParseInt(id[2]+strings.Repeat("0", 9-len(id[2])), 10, 64)
			at := time.Unix(sec, ns)
			if at.Before(cutoff) {
				return true
			}
			key := host + id[0]
			e := events[key]
			if e == nil {
				serial, err := strconv.ParseUint(id[3], 10, 64)
				if err != nil {
					return true
				}
				candidate := auditEvent{id: key, at: at, serial: serial}
				if len(newest) == auditMaxEvents {
					eventLimit = true
					if !candidate.newerThan(newest[0]) {
						return true
					}
					delete(events, newest[0].id)
					e = &candidate
					newest[0] = e
					heap.Fix(&newest, 0)
				} else {
					e = &candidate
					heap.Push(&newest, e)
				}
				events[key] = e
			}
			e.addRecord(recordType, line)
			return true
		})
		remaining -= used
		switch {
		case errors.Is(err, exec.ErrNotFound):
			scope.MissingDep(path, strings.TrimSpace(err.Error()+" "+detail))
		case log.Origin != "" && errors.Is(err, gzip.ErrHeader):
			recordUnknownLog(scope, log)
		case err != nil && log.Origin != "":
			recordDiscoveryError(scope, path, log.Origin, err)
		case err != nil:
			CollectionFileError(scope, path, err)
		case limited || eventLimit:
			scope.HitLimit(path, n, strings.TrimSpace("审计日志字节数、单行长度或事件数上限 "+detail))
		case log.Origin != "" && n > 0 && !recognized:
			recordUnknownLog(scope, log)
		case n == 0:
			scope.Read(path, 0, strings.TrimSpace("日志为空 "+detail))
		default:
			scope.Read(path, n, detail)
		}
	}
	sort.Slice(newest, func(i, j int) bool { return newest[i].newerThan(newest[j]) })
	return newest
}

func auditCompression(ext string) bool {
	switch ext {
	case ".gz", ".bz2", ".xz", ".zst":
		return true
	default:
		return false
	}
}

func readAuditFile(path string, maxBytes int64, consume func(string) bool) (int, int64, bool, error) {
	f, err := OpenEvidenceFile(path)
	if err != nil {
		return 0, 0, false, err
	}
	defer f.Close()
	var r io.Reader = f
	ext := filepath.Ext(path)
	compressed := auditCompression(ext)
	truncated, discardLine := false, false
	switch ext {
	case ".gz":
		gz, err := gzip.NewReader(f)
		if err != nil {
			return 0, 0, false, err
		}
		defer gz.Close()
		r = gz
	case ".bz2":
		r = bzip2.NewReader(f)
	case ".xz":
		return readAuditCommand(f, maxBytes, consume, "xz", "-dc", "--memlimit-decompress=128MiB")
	case ".zst":
		return readAuditCommand(f, maxBytes, consume, "zstd", "-dc")
	default:
		info, err := f.Stat()
		if err != nil {
			return 0, 0, false, err
		}
		size := info.Size()
		offset := max(int64(0), size-maxBytes)
		if offset > 0 {
			var preceding [1]byte
			if _, err := f.ReadAt(preceding[:], offset-1); err != nil {
				return 0, 0, false, err
			}
			truncated = true
			discardLine = preceding[0] != '\n'
		}
		r = io.NewSectionReader(f, offset, size-offset)
	}
	return readAuditLines(r, maxBytes, compressed, truncated, discardLine, consume)
}

func readAuditCommand(file *os.File, maxBytes int64, consume func(string) bool, command string, args ...string) (int, int64, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Stdin = file
	stderr := boundedCommandOutput{limit: 4096}
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return 0, 0, false, err
	}
	if err := cmd.Start(); err != nil {
		return 0, 0, false, err
	}
	n, used, limited, readErr := readAuditLines(out, maxBytes, true, false, false, consume)
	out.Close()
	waitErr := cmd.Wait()
	switch {
	case ctx.Err() != nil:
		return n, used, limited, fmt.Errorf("%s: %w", command, ctx.Err())
	case readErr != nil:
		return n, used, limited, readErr
	case waitErr != nil && !limited:
		return n, used, false, fmt.Errorf("%s: %w: %s", command, waitErr, strings.TrimSpace(string(stderr.data)))
	default:
		return n, used, limited, nil
	}
}

func readAuditLines(r io.Reader, maxBytes int64, compressed, truncated, discardLine bool, consume func(string) bool) (int, int64, bool, error) {
	limited := &io.LimitedReader{R: r, N: maxBytes}
	lines := bufio.NewReaderSize(limited, 64<<10)
	n := 0
	for {
		line, err := lines.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			truncated, discardLine = true, true
			continue
		}
		if err != nil && err != io.EOF {
			return n, maxBytes - limited.N, false, err
		}
		byteLimit := compressed && limited.N == 0
		if len(line) > 0 && !discardLine && (err == nil || !byteLimit) {
			n++
			if !consume(string(line)) {
				return n, maxBytes - limited.N, true, nil
			}
		}
		discardLine = false
		if err == io.EOF {
			return n, maxBytes - limited.N, truncated || byteLimit, nil
		}
	}
}

func decodeAuditValue(raw string) string {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		return raw[1 : len(raw)-1]
	}
	if b, err := hex.DecodeString(raw); err == nil {
		return string(b)
	}
	return raw
}

func (e *auditEvent) addRecord(kind, line string) {
	line, _, _ = strings.Cut(line, "\x1d")
	fields := map[string]string{}
	for _, field := range auditField.FindAllStringSubmatch(line, -1) {
		fields[field[1]] = strings.TrimSuffix(field[2], "'")
	}
	switch kind {
	case "SYSCALL":
		e.metadata = fields
	case "EXECVE":
		e.exec = true
		if e.args == nil {
			e.args = make(map[int]map[int]string)
		}
		for key, raw := range fields {
			m := auditArg.FindStringSubmatch(key)
			if m == nil {
				continue
			}
			idx, err := strconv.Atoi(m[1])
			if err != nil {
				continue
			}
			part := 0
			if m[2] != "" {
				part, err = strconv.Atoi(m[2])
				if err != nil {
					continue
				}
			}
			if e.args[idx] == nil {
				e.args[idx] = map[int]string{}
			}
			e.args[idx][part] = decodeAuditValue(raw)
		}
	case "CWD":
		e.cwd = decodeAuditValue(fields["cwd"])
	case "PATH":
		i, err := strconv.Atoi(fields["item"])
		if err != nil {
			return
		}
		if e.paths == nil {
			e.paths = map[int]string{}
		}
		e.paths[i] = decodeAuditValue(fields["name"])
	case "PROCTITLE":
		e.title = decodeAuditValue(fields["proctitle"])
	case "ADD_USER":
		e.user, e.userType = fields, kind
		e.addsUser = auditAddUserOp.MatchString(line)
	default:
		e.user, e.userType = fields, kind
	}
}

func auditValues[V any](m map[int]V) []V {
	keys := make([]int, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Ints(keys)
	out := make([]V, 0, len(keys))
	for _, key := range keys {
		out = append(out, m[key])
	}
	return out
}

func (e *auditEvent) command() string {
	var args []string
	for _, parts := range auditValues(e.args) {
		args = append(args, strings.Join(auditValues(parts), ""))
	}
	if len(args) == 0 && e.title != "" {
		args = strings.Split(strings.TrimSuffix(e.title, "\x00"), "\x00")
	}
	for i, arg := range args {
		if arg == "" || strings.ContainsAny(arg, " \t\r\n\"'\\") {
			args[i] = strconv.Quote(arg)
		}
	}
	return strings.Join(args, " ")
}

func (e *auditEvent) detail() string {
	parts := []string{e.id}
	if command := e.command(); command != "" {
		parts = append(parts, "cmd="+shared.RedactCloudMetadataCommand(command))
	}
	for _, pair := range []struct {
		fields map[string]string
		keys   []string
	}{
		{e.metadata, []string{"uid", "auid", "exe", "comm", "pid", "ppid"}},
		{e.user, []string{"acct", "addr", "res", "exe", "cmd", "uid", "auid", "pid"}},
	} {
		for _, key := range pair.keys {
			if v := pair.fields[key]; v != "" {
				if key == "cmd" {
					decoded := decodeAuditValue(v)
					if redacted := shared.RedactCloudMetadataCommand(decoded); redacted != decoded {
						v = redacted
					}
				}
				parts = append(parts, key+"="+v)
			}
		}
	}
	if e.cwd != "" {
		parts = append(parts, "cwd="+strconv.Quote(e.cwd))
	}
	for _, path := range auditValues(e.paths) {
		parts = append(parts, "path="+strconv.Quote(path))
	}
	return strings.Join(parts, " ")
}

// CollectAuditLog 将 auditd 当前和轮转日志的高危事件并入「日志审计」。
func CollectAuditLog(days int) []model.EventLogItem {
	return collectAuditLog(days, nil)
}

func collectAuditLog(days int, observe rules.SigmaObserver) []model.EventLogItem {
	scope := shared.SourceFor(model.DimLogAudit, shared.PartSysLog)
	var cutoff time.Time
	if days > 0 {
		cutoff = time.Now().AddDate(0, 0, -days)
	}
	events := ReadAuditEvents(auditDir, cutoff, scope)
	if observe != nil {
		for _, e := range events {
			e.observeSigma(observe)
		}
	}
	return AuditLogFindings(events, scope)
}

func AuditLogFindings(events []*auditEvent, scope model.SourceScope) []model.EventLogItem {
	var out []model.EventLogItem
	const trafficLimit = 20
	var trafficItems []model.EventLogItem
	trafficLimited := false
	for _, e := range events {
		var r shared.RiskAccumulator
		cat := ""
		trafficOnly := false
		command, userCommand := e.command(), decodeAuditValue(e.user["cmd"])
		if e.exec || e.userType == "USER_CMD" {
			traffic := append(shared.TrafficCommandReasons(command), shared.TrafficCommandReasons(userCommand)...)
			lower := strings.ToLower(command + " " + userCommand)
			for _, sig := range shared.SuspiciousCmd {
				if len(traffic) > 0 && (sig == "curl " || sig == "wget ") || !strings.Contains(lower, sig) {
					continue
				}
				r.Add(40, "auditd execve 含高危特征: "+strings.TrimSpace(sig))
				cat = "可疑 execve"
				break
			}
			if len(traffic) > 0 {
				if cat == "" {
					trafficOnly = true
					cat = "数据归集、传输或洪泛命令"
					r.Add(15, "")
				}
				r.Merge(0, traffic)
			}
		}
		if e.userType == "ADD_USER" && e.addsUser && e.user["res"] == "success" {
			r.Add(40, "auditd 记录到新建用户")
			cat = "新建用户"
		}
		if cat == "" && (e.user["res"] == "failed" || e.user["res"] == "failure") &&
			(e.userType == "USER_AUTH" || e.userType == "USER_LOGIN") {
			r.Add(20, "auditd 认证失败事件")
			cat = "认证失败"
		}
		if cat == "" {
			continue
		}
		if trafficOnly && len(trafficItems) >= trafficLimit {
			trafficLimited = true
			continue
		}
		if !trafficOnly && len(out) >= 80 {
			scope.HitLimit("auditd", len(out), fmt.Sprintf("高危事件展示上限: %d", len(out)))
			break
		}
		it := model.EventLogItem{Time: e.at.Format(time.RFC3339Nano), Channel: "auditd", Category: cat, Detail: shared.CleanLine(e.detail())}
		var hidden []string
		for _, text := range []string{command, userCommand} {
			if shared.RedactCloudMetadataCommand(text) != text {
				hidden = append(hidden, text)
			}
		}
		it.SetHiddenCommandMatcher(shared.HiddenCommandMatcher(hidden...))
		it.RiskLevel, it.RiskScore, it.RiskReasons = r.Result()
		if trafficOnly {
			trafficItems = append(trafficItems, it)
		} else {
			out = append(out, it)
		}
	}
	if trafficLimited {
		scope.HitLimit("auditd 流量取证", trafficLimit, "流量取证命令达到独立上报上限")
	}
	return append(out, trafficItems...)
}
