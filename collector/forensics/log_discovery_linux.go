//go:build linux

package forensics

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func discoverPlatformLogs(src model.SourceScope) []DiscoveredLog {
	logs := discoverConfiguredLogs(src)
	return append(logs, discoverProcessLogs("/proc", os.Getpid(), src)...)
}

func discoverConfiguredLogs(src model.SourceScope) []DiscoveredLog {
	var logs []DiscoveredLog
	for _, group := range []struct {
		parse func(string, string) []DiscoveredLog
		paths []string
	}{
		{parseAuditdLogConfig, []string{"/etc/audit/auditd.conf"}},
		{parseRsyslogLogConfig, []string{"/etc/rsyslog.conf", "/etc/rsyslog.d/*.conf"}},
		{parseLogrotateLogConfig, []string{"/etc/logrotate.conf", "/etc/logrotate.d/*"}},
		{parseSupervisorLogConfig, []string{"/etc/supervisor/supervisord.conf", "/etc/supervisor/conf.d/*.conf", "/etc/supervisord.conf", "/etc/supervisord.d/*.ini"}},
		{parseSystemdLogConfig, []string{"/etc/systemd/system/*.service"}},
	} {
		for _, pattern := range group.paths {
			for _, path := range logGlob(pattern, src) {
				if config, ok := readLogConfig(path, src); ok {
					logs = append(logs, group.parse(config, path)...)
				}
			}
		}
	}

	var syslogNGConfigs []struct{ path, body string }
	var combined strings.Builder
	for _, pattern := range []string{"/etc/syslog-ng/syslog-ng.conf", "/etc/syslog-ng/conf.d/*.conf"} {
		for _, path := range logGlob(pattern, src) {
			if config, ok := readLogConfig(path, src); ok {
				syslogNGConfigs = append(syslogNGConfigs, struct{ path, body string }{path, config})
				combined.WriteString(config)
				combined.WriteByte('\n')
			}
		}
	}
	authPaths := syslogNGAuthPaths(combined.String())
	for _, config := range syslogNGConfigs {
		logs = append(logs, syslogNGConfigLogs(config.body, config.path, authPaths)...)
	}

	const dockerConfig = "/etc/docker/daemon.json"
	dockerRoot := "/var/lib/docker"
	if config, ok := readLogConfig(dockerConfig, src); ok {
		var err error
		dockerRoot, err = parseDockerLogConfig(config)
		if err != nil {
			src.Record(dockerConfig, model.SourceUnsupported, 0, "无法解析 Docker 日志路径配置")
		}
	}
	for _, pattern := range []string{
		filepath.Join(dockerRoot, "containers", "*", "*-json.log"),
		"/var/log/pods/*/*/*.log", "/var/log/containers/*.log",
	} {
		for _, path := range logGlob(pattern, src) {
			logs = append(logs, DiscoveredLog{Path: path, Origin: pattern, Hint: "container"})
		}
	}
	return logs
}

func readLogConfig(path string, src model.SourceScope) (string, bool) {
	const maxBytes = 1 << 20
	f, err := OpenEvidenceFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			recordDiscoveryError(src, path, "读取日志配置", err)
		}
		return "", false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	switch {
	case err != nil:
		recordDiscoveryError(src, path, "读取日志配置", err)
	case len(b) > maxBytes:
		src.HitLimit(path, 0, "日志配置大小超过上限")
	default:
		return string(b), true
	}
	return "", false
}

// Read directory components explicitly so a denied glob is not mistaken for no matches.
func logGlob(pattern string, src model.SourceScope) []string {
	start := strings.IndexAny(pattern, "*?[")
	if start < 0 {
		return []string{pattern}
	}
	slash := strings.LastIndexByte(pattern[:start], '/')
	parent := pattern[:slash+1]
	if parent == "" {
		parent = "."
	}
	component, rest, hasRest := strings.Cut(pattern[slash+1:], "/")
	entries, err := os.ReadDir(parent)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			recordDiscoveryError(src, parent, "展开日志路径 "+pattern, err)
		}
		return nil
	}
	var paths []string
	for _, entry := range entries {
		if match, _ := filepath.Match(component, entry.Name()); !match {
			continue
		}
		path := filepath.Join(parent, entry.Name())
		if hasRest {
			if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				paths = append(paths, logGlob(path+"/"+rest, src)...)
			}
		} else if !entry.IsDir() {
			paths = append(paths, path)
		}
	}
	return paths
}

func discoverProcessLogs(procRoot string, self int, src model.SourceScope) []DiscoveredLog {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		recordDiscoveryError(src, procRoot, "枚举进程", err)
		return nil
	}
	var logs []DiscoveredLog
	denied := 0
	for _, entry := range entries {
		if shared.ScanAborted() {
			break
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == self || !entry.IsDir() {
			continue
		}
		dir := filepath.Join(procRoot, entry.Name())
		cmdPath := filepath.Join(dir, "cmdline")
		if cmdline, err := readProcLogMetadata(cmdPath); err == nil && strings.Contains(cmdline, "log") {
			cwd, _ := os.Readlink(filepath.Join(dir, "cwd"))
			logs = append(logs, parseProcessLogArgs(cmdline, cmdPath, cwd)...)
		}
		fds, err := os.ReadDir(filepath.Join(dir, "fd"))
		if errors.Is(err, os.ErrPermission) {
			denied++
		}
		pidDenied := false
		for _, fd := range fds {
			fdPath := filepath.Join(dir, "fd", fd.Name())
			path, err := os.Readlink(fdPath)
			if errors.Is(err, os.ErrPermission) {
				pidDenied = true
			}
			if err != nil || !processLogPath(path) {
				continue
			}
			info, err := readProcLogMetadata(filepath.Join(dir, "fdinfo", fd.Name()))
			if errors.Is(err, os.ErrPermission) {
				pidDenied = true
			}
			if err != nil || !writableLogFD(info) {
				continue
			}
			fi, err := os.Stat(fdPath)
			if errors.Is(err, os.ErrPermission) {
				pidDenied = true
			}
			if err != nil || !fi.Mode().IsRegular() {
				continue
			}
			log := DiscoveredLog{Path: path, Origin: fdPath, Hint: "unknown"}
			if current, err := os.Stat(path); err != nil || !os.SameFile(fi, current) {
				log.readPath = fdPath
			}
			logs = append(logs, log)
		}
		if pidDenied {
			denied++
		}
	}
	if denied > 0 {
		src.NoPermission(filepath.Join(procRoot, "<pid>/fd"), strconv.Itoa(denied)+" 个进程的日志文件描述符无法完整检查")
	}
	return logs
}

func readProcLogMetadata(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	return string(b), err
}

func processLogPath(path string) bool {
	if !allowedDiscoveredPath(path) {
		return false
	}
	low := strings.ToLower(strings.TrimSuffix(path, " (deleted)"))
	return strings.HasSuffix(low, ".log") || strings.HasSuffix(low, ".out") ||
		strings.HasSuffix(low, ".err") || strings.Contains(low, "/log/") || strings.Contains(low, "/logs/")
}

func writableLogFD(info string) bool {
	for line := range strings.SplitSeq(info, "\n") {
		if raw, ok := strings.CutPrefix(line, "flags:"); ok {
			flags, err := strconv.ParseUint(strings.TrimSpace(raw), 8, 64)
			return err == nil && (flags&syscall.O_ACCMODE == syscall.O_WRONLY ||
				flags&syscall.O_ACCMODE == syscall.O_RDWR || flags&syscall.O_APPEND != 0)
		}
	}
	return false
}

func openDiscoveredLog(path string) (*os.File, error) {
	return OpenEvidenceFile(path)
}

func expandDiscoveredLog(log DiscoveredLog, src model.SourceScope) []DiscoveredLog {
	var paths []string
	if log.Hint == "auditd" {
		paths = auditLogFilePaths(log.Path, log.Origin, src)
	} else if log.glob && strings.ContainsAny(log.Path, "*?[") {
		paths = logGlob(log.Path, src)
	} else {
		return []DiscoveredLog{log}
	}
	logs := make([]DiscoveredLog, 0, len(paths))
	for _, path := range paths {
		next := log
		next.Path = path
		if log.Hint == "auditd" {
			next.auditGroup = log.Path
		}
		logs = append(logs, next)
	}
	return logs
}

func collectDiscoveredAudit(logs []DiscoveredLog, cutoff time.Time, src model.SourceScope) []model.EventLogItem {
	return AuditLogFindings(readAuditEvents(logs, cutoff, src), src)
}

func isCompressedAuditLog(log DiscoveredLog) bool {
	return log.auditGroup != "" && auditCompression(filepath.Ext(log.Path))
}
