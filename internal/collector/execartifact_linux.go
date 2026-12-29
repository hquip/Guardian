//go:build linux

package collector

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func CollectExecArtifacts() []ExecArtifactItem {
	scope := SourceFor(DimExecArtifacts, "执行痕迹")
	dirs := []string{"/tmp", "/dev/shm", "/var/tmp"}
	out := auditExecArtifacts(readAuditEvents(auditDir, time.Time{}, scope), scope)
	for _, dir := range dirs {
		out = append(out, tempExecArtifacts(dir, scope)...)
	}
	out = append(out, procExecArtifacts("/proc", dirs, scope)...)
	data := collectLinuxCommand(scope, "journalctl (sudo/cron)", 2<<20, "journalctl",
		"--no-pager", "-n", "501", "-o", "short-iso", "_COMM=sudo", "+", "SYSLOG_IDENTIFIER=CRON", "+", "SYSLOG_IDENTIFIER=CROND")
	out = append(out, journalExecArtifacts(data, scope)...)
	for _, path := range []string{"/var/account/pacct", "/var/log/account/pacct", "/var/log/pacct"} {
		if _, err := os.Stat(path); err != nil {
			collectionFileError(scope, path, err)
			continue
		}
		data := collectLinuxCommand(scope, path, 256<<10, "lastcomm", "-f", path)
		out = append(out, processAccountingArtifacts(data)...)
	}
	return out
}

func processAccountingArtifacts(data []byte) []ExecArtifactItem {
	const commandWidth = 16 // GNU lastcomm prints the kernel command name in a fixed-width column.
	var out []ExecArtifactItem
	for line := range strings.SplitSeq(string(data), "\n") {
		if len(line) <= commandWidth {
			continue
		}
		if name := strings.TrimSpace(line[:commandWidth]); name != "" {
			out = append(out, ExecArtifactItem{Source: "process accounting", Name: name, Detail: line, RiskLevel: RiskInfo})
		}
	}
	return out
}

func auditExecArtifacts(events []*auditEvent, scope SourceScope) []ExecArtifactItem {
	var out []ExecArtifactItem
	for _, event := range events {
		if !event.exec && event.userType != "USER_CMD" {
			continue
		}
		if len(out) == 500 {
			scope.HitLimit("auditd", len(out), "执行痕迹展示上限")
			break
		}
		name := decodeAuditValue(event.metadata["exe"])
		if name == "" {
			name = redactCloudMetadataCommand(event.command())
		}
		if name == "" {
			name = redactCloudMetadataCommand(decodeAuditValue(event.user["cmd"]))
		}
		var risk riskAccumulator
		if hit, ok := matchAny(strings.ToLower(event.command()+" "+decodeAuditValue(event.user["cmd"])), suspiciousCmd); ok {
			risk.add(40, "auditd 命令含高危特征: "+strings.TrimSpace(hit))
		}
		level, _, reasons := risk.result()
		out = append(out, ExecArtifactItem{Source: "auditd", Name: name, Detail: event.detail(), Time: fmtTime(event.at), RiskLevel: level, RiskReasons: reasons})
	}
	return out
}

func tempExecArtifacts(dir string, scope SourceScope) []ExecArtifactItem {
	var out []ExecArtifactItem
	visited := 0
	limited := false
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			collectionFileError(scope, path, err)
			return nil
		}
		visited++
		if visited > 20000 || len(out) >= 300 {
			limited = true
			return fs.SkipAll
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			collectionFileError(scope, path, err)
			return nil
		}
		if info.Mode().Perm()&0o111 == 0 {
			return nil
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		detail := "临时目录可执行文件（不证明已运行）；mtime=" + fmtTime(info.ModTime())
		if ok {
			detail += "；atime=" + fmtTime(time.Unix(st.Atim.Unix()))
		}
		out = append(out, ExecArtifactItem{Source: dir, Name: path, Detail: detail, Time: fmtTime(info.ModTime()), RiskLevel: RiskLow})
		return nil
	})
	if err != nil {
		collectionFileError(scope, dir, err)
	} else if limited {
		scope.HitLimit(dir, len(out), "临时目录遍历或条目上限")
	} else if visited > 0 {
		scope.Read(dir, len(out), "")
	}
	return out
}

func procExecArtifacts(proc string, dirs []string, scope SourceScope) []ExecArtifactItem {
	entries, err := os.ReadDir(proc)
	if err != nil {
		collectionFileError(scope, proc, err)
		return nil
	}
	var out []ExecArtifactItem
	source := filepath.Join(proc, "*/exe")
	visited := 0
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil || !entry.IsDir() {
			continue
		}
		if visited >= 10000 || len(out) >= 500 {
			scope.HitLimit(source, len(out), "进程遍历或条目上限")
			return out
		}
		visited++
		path := filepath.Join(proc, entry.Name(), "exe")
		target, err := os.Readlink(path)
		if err != nil {
			collectionFileError(scope, path, err)
			continue
		}
		level := RiskInfo
		for _, dir := range dirs {
			if strings.HasPrefix(target, dir+"/") {
				level = RiskMedium
				break
			}
		}
		if strings.HasSuffix(target, " (deleted)") {
			level = RiskHigh
		}
		if level != RiskInfo {
			out = append(out, ExecArtifactItem{Source: source, Name: target, Detail: "正在运行；PID=" + entry.Name(), RiskLevel: level})
		}
	}
	scope.Read(source, len(out), "无法读取的进程单独列出")
	return out
}

func journalExecArtifacts(data []byte, scope SourceScope) []ExecArtifactItem {
	var out []ExecArtifactItem
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) > 500 {
		scope.HitLimit("journalctl (sudo/cron)", 500, "日志条数上限")
		lines = lines[len(lines)-500:]
	}
	for _, line := range lines {
		_, cmd, found := strings.Cut(line, "COMMAND=")
		if !found {
			_, cmd, found = strings.Cut(line, " CMD (")
			cmd = strings.TrimSuffix(cmd, ")")
		}
		if found && cmd != "" {
			ts, _, _ := strings.Cut(line, " ")
			out = append(out, ExecArtifactItem{Source: "journalctl", Name: cmd, Detail: line, Time: ts, RiskLevel: RiskInfo})
		}
	}
	return out
}

func collectLinuxCommand(scope SourceScope, source string, limit int64, name string, args ...string) []byte {
	binary, err := exec.LookPath(name)
	if err != nil {
		if os.IsPermission(err) || err == exec.ErrDot {
			scope.NoPermission(source, err.Error())
		} else {
			scope.MissingDep(source, err.Error())
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.WaitDelay = time.Second
	stdout, stderr := boundedCommandOutput{limit: int(limit), stop: cancel}, boundedCommandOutput{limit: 4096}
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	data := stdout.data
	detail := strings.TrimSpace(string(stderr.data))
	lower := strings.ToLower(detail)
	switch {
	case stdout.limited:
		scope.HitLimit(source, len(data), fmt.Sprintf("命令输出超过 %d 字节", limit))
	case ctx.Err() != nil:
		scope.HitLimit(source, len(data), "命令超时")
	case strings.Contains(lower, "permission denied") || strings.Contains(lower, "operation not permitted") || strings.Contains(lower, "insufficient permissions") || strings.Contains(lower, "not seeing messages") || strings.Contains(lower, "you are currently not seeing"):
		scope.Record(source, SourceNoPermission, len(data), detail)
	case strings.Contains(lower, "no journal files were found") || strings.Contains(lower, "no such file or directory"):
		scope.NotFound(source, detail)
	case err != nil:
		if !scope.RecordFileErr(source, err, detail) {
			scope.HitLimit(source, len(data), fmt.Sprintf("命令未完整读取: %v %s", err, detail))
		}
	default:
		scope.Read(source, len(data), "字节")
	}
	return data
}

type boundedCommandOutput struct {
	data    []byte
	limit   int
	limited bool
	stop    context.CancelFunc
}

func (b *boundedCommandOutput) Write(p []byte) (int, error) {
	n := min(len(p), b.limit-len(b.data))
	b.data = append(b.data, p[:n]...)
	if n < len(p) {
		b.limited = true
		if b.stop != nil {
			b.stop()
		}
	}
	return len(p), nil
}
