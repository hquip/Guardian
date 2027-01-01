package forensics

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"guardian/collector/shared"
	"guardian/model"
)

const PartLogDiscovery = "非默认路径日志发现"

type DiscoveredLog struct {
	Path   string
	Origin string
	Hint   string

	readPath   string
	auditGroup string
	glob       bool
}

func (log DiscoveredLog) openPath() string {
	if log.readPath != "" {
		return log.readPath
	}
	return log.Path
}

func CollectDiscoveredLogs(days int, extraDirs []string) []model.EventLogItem {
	src := shared.SourceFor(model.DimLogAudit, PartLogDiscovery)
	logs := discoverPlatformLogs(src)
	for _, dir := range extraDirs {
		logs = append(logs, walkExtraLogs(dir, src)...)
	}
	var auditCutoff time.Time
	if n := shared.EffectiveDays(days, 0); n > 0 {
		auditCutoff = time.Now().AddDate(0, 0, -n)
	}
	out := collectDiscoveredLogs(logs, time.Now().AddDate(0, 0, -shared.NormDays(days)), auditCutoff, src)
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].RiskScore > out[j].RiskScore
	})
	return ApplyEventLogCap(out, EventLogMaxLinux)
}

func allowedDiscoveredPath(path string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	for _, dir := range []string{"/dev", "/proc", "/sys"} {
		if path == dir || strings.HasPrefix(path, dir+"/") {
			return false
		}
	}
	return true
}

func defaultDiscoveredLog(path string) bool {
	if defaultPlatformDiscoveredLog(path) {
		return true
	}
	switch path {
	case "/var/log/auth.log", "/var/log/auth.log.1", "/var/log/secure", "/var/log/secure.1":
		return true
	}
	return (path == "/var/log/audit/audit.log" || strings.HasPrefix(path, "/var/log/audit/audit.log.")) &&
		!strings.HasSuffix(path, " (deleted)")
}

func walkExtraLogs(dir string, src model.SourceScope) []DiscoveredLog {
	const maxDepth, maxFiles = 4, 200
	path, err := filepath.Abs(dir)
	if err != nil {
		recordDiscoveryError(src, dir, "-log-dir", err)
		return nil
	}
	root, err := filepath.EvalSymlinks(path)
	if err != nil {
		recordDiscoveryError(src, path, "-log-dir", err)
		return nil
	}
	fi, err := os.Stat(root)
	if err != nil {
		recordDiscoveryError(src, path, "-log-dir", err)
		return nil
	}
	if !fi.IsDir() || !allowedDiscoveredPath(root) {
		src.Record(path, model.SourceUnsupported, 0, "-log-dir 需要普通日志目录")
		return nil
	}
	var logs []DiscoveredLog
	limited, failed := false, false
	prefix := strings.TrimRight(root, string(filepath.Separator)) + string(filepath.Separator)
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if shared.ScanAborted() {
			return fs.SkipAll
		}
		if err != nil {
			failed = true
			recordDiscoveryError(src, p, "-log-dir "+path, err)
			return nil
		}
		if d.IsDir() {
			if p != root && strings.Count(strings.TrimPrefix(p, prefix), string(filepath.Separator))+1 >= maxDepth {
				limited = true
				return fs.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() || d.Type()&os.ModeSymlink != 0 {
			if len(logs) == maxFiles {
				limited = true
				return fs.SkipAll
			}
			logs = append(logs, DiscoveredLog{Path: p, Origin: "-log-dir " + path, Hint: "unknown"})
		}
		return nil
	})
	if err != nil {
		recordDiscoveryError(src, path, "-log-dir", err)
	}
	if limited {
		src.HitLimit(path, len(logs), "-log-dir 日志目录深度或文件数上限")
	} else if len(logs) == 0 && !failed && err == nil && !shared.ScanAborted() {
		src.Read(path, 0, "-log-dir 未发现日志文件")
	}
	return logs
}

func recordDiscoveryError(src model.SourceScope, path, origin string, err error) {
	detail := fmt.Sprintf("%v（来源: %s）", err, origin)
	if !src.RecordFileErr(path, err, detail) {
		src.Unavailable(path, detail)
	}
}

func recordUnknownLog(src model.SourceScope, log DiscoveredLog) {
	src.Record(log.Path, model.SourceUnsupported, 0, "已发现日志但格式未知/无法解析（来源: "+log.Origin+"）")
}

func uniqueDiscoveredLogs(logs []DiscoveredLog, src model.SourceScope) []DiscoveredLog {
	var out []DiscoveredLog
	seen := map[string]int{}
	priority := map[string]int{"auditd": 3, "evtx": 3, "auth": 2, "container": 1}
	for _, candidate := range logs {
		candidate.Path = filepath.Clean(candidate.Path)
		if !allowedDiscoveredPath(candidate.Path) {
			src.Record(candidate.Path, model.SourceUnsupported, 0, "不是普通日志路径（来源: "+candidate.Origin+"）")
			continue
		}
		if defaultDiscoveredLog(candidate.Path) && candidate.readPath == "" {
			continue
		}
		for _, log := range expandDiscoveredLog(candidate, src) {
			key := log.Path
			if log.readPath == "" {
				if p, err := filepath.EvalSymlinks(log.Path); err == nil {
					key = p
				}
				if defaultDiscoveredLog(key) {
					continue
				}
				if !allowedDiscoveredPath(key) {
					src.Record(log.Path, model.SourceUnsupported, 0, "不是普通日志路径（来源: "+log.Origin+"）")
					continue
				}
			}
			if runtime.GOOS == "windows" {
				key = strings.ToLower(key)
			}
			if i, ok := seen[key]; ok {
				if priority[log.Hint] > priority[out[i].Hint] {
					out[i] = log
				}
				continue
			}
			seen[key] = len(out)
			out = append(out, log)
		}
	}
	return out
}

func collectDiscoveredLogs(logs []DiscoveredLog, cutoff, auditCutoff time.Time, src model.SourceScope) []model.EventLogItem {
	var out []model.EventLogItem
	auditGroups := make(map[string][]DiscoveredLog)
	var groupOrder []string
	for _, log := range uniqueDiscoveredLogs(logs, src) {
		if shared.ScanAborted() {
			return out
		}
		if events, handled := collectNativeDiscoveredLog(log, auditCutoff, src); handled {
			out = append(out, events...)
			continue
		}
		events, audit := scanDiscoveredLog(log, cutoff, src)
		out = append(out, events...)
		if audit {
			key := log.auditGroup
			if key == "" {
				key = log.Path
			}
			if len(auditGroups[key]) == 0 {
				groupOrder = append(groupOrder, key)
			}
			auditGroups[key] = append(auditGroups[key], log)
		}
	}
	for _, key := range groupOrder {
		if shared.ScanAborted() {
			break
		}
		out = append(out, collectDiscoveredAudit(auditGroups[key], auditCutoff, src)...)
	}
	return out
}

type discoveredFormat string

const (
	formatEmpty  discoveredFormat = "空日志"
	formatAudit  discoveredFormat = "Auditd"
	formatAuth   discoveredFormat = "Auth/Syslog"
	formatDocker discoveredFormat = "Docker JSON"
	formatCRI    discoveredFormat = "CRI"
	formatWeb    discoveredFormat = "Web access"
	formatJSON   discoveredFormat = "JSON 应用日志"
	formatText   discoveredFormat = "文本日志"
)

var (
	auditLogLine    = regexp.MustCompile("^(?:node=\\S+\\s+)?type=\\S+\\s+msg=audit\\([0-9]+(?:\\.[0-9]+)?:[0-9]+\\)")
	authLogProgram  = regexp.MustCompile("(?i)(?:^|\\s)(?:sshd(?:-session)?|sudo|useradd)(?:\\[[0-9]+\\])?:")
	sshAccepted     = regexp.MustCompile("^(?:Accepted (?:password|publickey|keyboard-interactive(?:/pam)?|hostbased) for )\\S+ from \\S+")
	textLogLevel    = regexp.MustCompile("(?i)^(?:\\[)?(?:trace|debug|info|notice|warn(?:ing)?|error|fatal|crit(?:ical)?|alert|emerg)(?:[\\s:\\]:-]|$)")
	webAccessLine   = regexp.MustCompile("\\[([0-9]{1,2}/[A-Za-z]{3}/[0-9]{4}:[^]]+)\\]\\s+\"[A-Z]+\\s+.+?\\s+HTTP/[0-9.]+\"\\s+[0-9]{3}")
	appLoginFailure = regexp.MustCompile("(?i)\\b(?:login failed|failed login|login failure|invalid credentials)\\b")
	appSQLi         = regexp.MustCompile("(?i)\\bunion(?:\\s|\\+)+(?:all(?:\\s|\\+)+)?select\\b")
)

func detectDiscoveredFormat(sample []byte, hint string) discoveredFormat {
	if bytes.IndexByte(sample, 0) >= 0 {
		return ""
	}
	bad := 0
	for rest := sample; len(rest) > 0; {
		r, n := utf8.DecodeRune(rest)
		if (r == utf8.RuneError && n == 1) || (!unicode.IsPrint(r) && !unicode.IsSpace(r)) {
			bad += n
		}
		rest = rest[n:]
	}
	if bad*10 > len(sample)*3 {
		return ""
	}
	if len(bytes.TrimSpace(sample)) == 0 {
		return formatEmpty
	}
	var ordinary discoveredFormat
	for raw := range strings.SplitSeq(string(sample), "\n") {
		line := strings.TrimSpace(raw)
		if hint != "auditd" {
			if f, _, _, ok := unwrapDiscoveredLine(line); ok {
				return f
			}
			if jsonLogFields(line) != nil {
				return formatJSON
			}
		}
		switch {
		case auditLogLine.MatchString(line):
			return formatAudit
		case hint == "auditd":
			// A configured auditd destination must have recognizable audit records.
		case hint == "auth" && (isAuthLogLine(line) || hasLogTimestamp(line)):
			return formatAuth
		case authLogProgram.MatchString(line) || sshAccepted.MatchString(line):
			ordinary = formatAuth
		case ordinary == formatAuth:
			continue
		default:
			if webAccessLine.MatchString(line) {
				ordinary = formatWeb
			} else if ordinary == "" && (hasLogTimestamp(line) || textLogLevel.MatchString(line)) {
				ordinary = formatText
			}
		}
	}
	return ordinary
}

func jsonLogFields(line string) map[string]json.RawMessage {
	if !strings.HasPrefix(line, "{") {
		return nil
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(line), &fields) != nil {
		return nil
	}
	for _, key := range []string{"message", "msg", "time", "timestamp", "@timestamp", "level", "event", "log", "uri", "path", "url", "request"} {
		if _, ok := fields[key]; ok {
			return fields
		}
	}
	return nil
}

func isAuthLogLine(line string) bool {
	low := strings.ToLower(line)
	return authLogProgram.MatchString(line) || sshAccepted.MatchString(strings.TrimSpace(line)) || strings.Contains(low, "failed password") ||
		strings.Contains(low, "authentication failure") || strings.Contains(line, "Invalid user")
}

func jsonLogTime(field json.RawMessage) time.Time {
	var stamp string
	if json.Unmarshal(field, &stamp) != nil {
		stamp = string(field)
	}
	if n, err := strconv.ParseInt(stamp, 10, 64); err == nil {
		switch {
		case n >= 1e17 || n <= -1e17:
			return time.Unix(0, n)
		case n >= 1e14 || n <= -1e14:
			return time.UnixMicro(n)
		case n >= 1e11 || n <= -1e11:
			return time.UnixMilli(n)
		default:
			return time.Unix(n, 0)
		}
	}
	_, at := parseAuthTime(stamp)
	return at
}

func hasLogTimestamp(line string) bool {
	_, t := parseAuthTime(line)
	return !t.IsZero()
}

func unwrapDiscoveredLine(line string) (discoveredFormat, string, time.Time, bool) {
	if strings.HasPrefix(line, "{") {
		var record struct {
			Log    *string
			Stream string
			Time   string
		}
		if json.Unmarshal([]byte(line), &record) == nil && record.Log != nil && (record.Stream == "stdout" || record.Stream == "stderr") {
			at, _ := time.Parse(time.RFC3339Nano, record.Time)
			return formatDocker, *record.Log, at, true
		}
		return "", "", time.Time{}, false
	}
	stamp, tail, _ := strings.Cut(line, " ")
	stream, tail, _ := strings.Cut(tail, " ")
	flag, msg, hasMsg := strings.Cut(tail, " ")
	if !hasMsg || (stream != "stdout" && stream != "stderr") || (flag != "F" && flag != "P") {
		return "", "", time.Time{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, stamp)
	return formatCRI, msg, at, err == nil
}

func scanDiscoveredLog(log DiscoveredLog, cutoff time.Time, src model.SourceScope) ([]model.EventLogItem, bool) {
	if isCompressedAuditLog(log) {
		return nil, true
	}
	f, err := openDiscoveredLog(log.openPath())
	if err != nil {
		recordDiscoveryError(src, log.Path, log.Origin, err)
		return nil, false
	}
	defer f.Close()
	const sampleSize, maxBytes = 32 << 10, 8 << 20
	const maxLine = 1 << 20

	reader := bufio.NewReaderSize(f, sampleSize)
	sample, err := reader.Peek(sampleSize)
	if err == nil {
		lastLine := sample[bytes.LastIndexByte(sample, '\n')+1:]
		if bytes.HasPrefix(bytes.TrimSpace(lastLine), []byte("{\"")) && !json.Valid(bytes.TrimSpace(lastLine)) {
			// Read through the record without consuming it before format detection.
			reader = bufio.NewReaderSize(reader, maxLine)
			sample, err = reader.Peek(maxLine)
			if errors.Is(err, bufio.ErrBufferFull) {
				err = nil
			}
		}
	}
	if err != nil && !errors.Is(err, io.EOF) {
		recordDiscoveryError(src, log.Path, log.Origin, err)
		return nil, false
	}
	format := detectDiscoveredFormat(sample, log.Hint)
	if format == "" {
		recordUnknownLog(src, log)
		return nil, false
	}
	if format == formatAudit {
		return nil, true
	}

	info, err := f.Stat()
	if err != nil {
		recordDiscoveryError(src, log.Path, log.Origin, err)
		return nil, false
	}
	limited := info.Size() > maxBytes
	if limited {
		offset := info.Size() - maxBytes
		if _, err := f.Seek(offset-1, io.SeekStart); err != nil {
			recordDiscoveryError(src, log.Path, log.Origin, err)
			return nil, false
		}
		reader.Reset(f)
		if b, err := reader.ReadByte(); err == nil && b != '\n' {
			for {
				_, err = reader.ReadSlice('\n')
				if !errors.Is(err, bufio.ErrBufferFull) {
					break
				}
			}
		}
	}
	s := bufio.NewScanner(io.LimitReader(reader, maxBytes))
	s.Buffer(make([]byte, 64<<10), maxLine)
	var out []model.EventLogItem
	var authLines []string
	seenSignals := map[string]bool{}
	var lines, malformed, loginFailures int
	var lastFailure string
	fragments := make(map[string]string)
	inspectSignal := func(line, ts string) {
		if signal := discoveredLogSignal(line); signal != "" && !seenSignals[signal] {
			seenSignals[signal] = true
			out = append(out, discoveredLogEvent(log, ts, "可疑日志特征", signal, 40))
		}
	}
	for s.Scan() {
		if shared.ScanAborted() {
			return out, false
		}
		lines++
		raw := s.Text()
		if strings.ContainsRune(raw, 0) {
			malformed++
			continue
		}
		var recordTime time.Time
		if format == formatCRI || format == formatDocker {
			actual, content, at, ok := unwrapDiscoveredLine(raw)
			if !ok || actual != format {
				malformed++
				continue
			}
			raw, recordTime = content, at
			if format == formatCRI {
				parts := strings.SplitN(s.Text(), " ", 4)
				stream := parts[1]
				raw = fragments[stream] + raw
				switch {
				case len(raw) > maxLine:
					delete(fragments, stream)
					malformed++
					continue
				case parts[2] == "P":
					fragments[stream] = raw
					continue
				default:
					delete(fragments, stream)
				}
			}
		}
		if format == formatWeb {
			if match := webAccessLine.FindStringSubmatch(raw); match != nil {
				recordTime, _ = time.Parse("2/Jan/2006:15:04:05 -0700", match[1])
			}
		} else if format == formatJSON || format == formatDocker || format == formatCRI {
			if fields := jsonLogFields(strings.TrimSpace(raw)); fields != nil {
				for _, key := range []string{"time", "timestamp", "@timestamp"} {
					if recordTime.IsZero() {
						recordTime = jsonLogTime(fields[key])
					}
				}
				if recordTime.IsZero() || !recordTime.Before(cutoff) {
					ts := ""
					if !recordTime.IsZero() {
						ts = recordTime.Format(time.RFC3339Nano)
					}
					for _, key := range slices.Sorted(maps.Keys(fields)) {
						var value string
						if json.Unmarshal(fields[key], &value) == nil {
							inspectSignal(value, ts)
						}
					}
					inspectSignal(raw, ts)
				}
				for _, key := range []string{"message", "msg", "log"} {
					var msg string
					if json.Unmarshal(fields[key], &msg) == nil && msg != "" {
						raw = msg
						break
					}
				}
			}
		}
		for line := range strings.SplitSeq(raw, "\n") {
			ts, at := parseAuthTime(line)
			if !recordTime.IsZero() {
				at, ts = recordTime, recordTime.Format(time.RFC3339Nano)
			}
			if !at.IsZero() && at.Before(cutoff) {
				continue
			}
			authLine := isAuthLogLine(line)
			if authLine || format == formatAuth {
				if !recordTime.IsZero() {
					line = ts + " " + line
				}
				authLines = append(authLines, line)
			}
			if appLoginFailure.MatchString(line) && !authLine {
				loginFailures++
				lastFailure = ts
			}
			inspectSignal(line, ts)
		}
	}
	malformed += len(fragments)
	auth := collectTextAuth([]string{log.Path}, cutoff, model.SourceScope{}, func(_ string, visit func(string) bool) (int, error) {
		for i, line := range authLines {
			if !visit(line) {
				return i + 1, nil
			}
		}
		return len(authLines), nil
	})
	for i := range auth {
		auth[i].Detail += "（日志: " + shared.CleanLine(log.Path) + "）"
	}
	out = append(out, auth...)
	if loginFailures >= 5 {
		out = append(out, discoveredLogEvent(log, lastFailure, "应用登录失败", fmt.Sprintf("%d 次登录失败", loginFailures), 40))
	}
	detail := fmt.Sprintf("格式: %s; 来源: %s", format, log.Origin)
	switch {
	case s.Err() != nil:
		recordDiscoveryError(src, log.Path, log.Origin, s.Err())
	case malformed > 0:
		src.Record(log.Path, model.SourceUnsupported, lines-malformed, fmt.Sprintf("%d 行无法解析; %s", malformed, detail))
	case limited:
		src.HitLimit(log.Path, lines, "仅分析日志尾部; "+detail)
	default:
		src.Read(log.Path, lines, detail)
	}
	return out, false
}

func discoveredLogSignal(line string) string {
	low := strings.ToLower(line)
	if strings.Contains(low, "%") {
		if decoded, err := url.PathUnescape(low); err == nil {
			low = strings.ToLower(decoded)
		}
	}
	switch {
	case strings.Contains(low, "$"+"{jndi:"):
		return "JNDI 注入特征"
	case appSQLi.MatchString(low):
		return "SQL 注入特征"
	case strings.Contains(low, "/etc/passwd"):
		return "敏感系统文件路径"
	case strings.Contains(low, "webshell"):
		return "WebShell 特征"
	case strings.Contains(low, "remote code execution") || strings.Contains(low, "java.lang.runtime.exec"):
		return "远程代码执行特征"
	}
	return ""
}

func discoveredLogEvent(log DiscoveredLog, ts, category, reason string, score int) model.EventLogItem {
	var risk shared.RiskAccumulator
	risk.Add(score, reason)
	level, points, reasons := risk.Result()
	return model.EventLogItem{Time: ts, Channel: log.Path, Category: category,
		Detail: shared.CleanLine(reason), RiskLevel: level, RiskScore: points, RiskReasons: reasons}
}
