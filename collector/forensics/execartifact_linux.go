//go:build linux

package forensics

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

	"guardian/collector/shared"
	"guardian/model"
)

func CollectExecArtifacts() []model.ExecArtifactItem {
	scope := shared.SourceFor(model.DimExecArtifacts, "执行痕迹")
	dirs := []string{"/tmp", "/dev/shm", "/var/tmp"}
	out := auditExecArtifacts(ReadAuditEvents(auditDir, time.Time{}, scope), scope)
	for _, dir := range dirs {
		out = append(out, tempExecArtifacts(dir, scope)...)
	}
	out = append(out, procExecArtifacts("/proc", dirs, scope)...)
	out = append(out, collectJournalExecArtifacts(scope)...)
	for _, path := range []string{"/var/account/pacct", "/var/log/account/pacct", "/var/log/pacct"} {
		if _, err := os.Stat(path); err != nil {
			CollectionFileError(scope, path, err)
			continue
		}
		data := collectLinuxCommand(scope, path, 256<<10, "lastcomm", "-f", path)
		out = append(out, processAccountingArtifacts(data)...)
	}
	return out
}

func processAccountingArtifacts(data []byte) []model.ExecArtifactItem {
	const commandWidth = 16 // GNU lastcomm prints the kernel command name in a fixed-width column.
	var out []model.ExecArtifactItem
	for line := range strings.SplitSeq(string(data), "\n") {
		if len(line) <= commandWidth {
			continue
		}
		if name := strings.TrimSpace(line[:commandWidth]); name != "" {
			out = append(out, model.ExecArtifactItem{Source: "process accounting", Name: name, Detail: line, RiskLevel: model.RiskInfo})
		}
	}
	return out
}

func auditExecArtifacts(events []*auditEvent, scope model.SourceScope) []model.ExecArtifactItem {
	var out []model.ExecArtifactItem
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
			name = shared.RedactCloudMetadataCommand(event.command())
		}
		if name == "" {
			name = shared.RedactCloudMetadataCommand(decodeAuditValue(event.user["cmd"]))
		}
		var risk shared.RiskAccumulator
		if hit, ok := shared.MatchAny(strings.ToLower(event.command()+" "+decodeAuditValue(event.user["cmd"])), shared.SuspiciousCmd); ok {
			risk.Add(40, "auditd 命令含高危特征: "+strings.TrimSpace(hit))
		}
		level, _, reasons := risk.Result()
		out = append(out, model.ExecArtifactItem{Source: "auditd", Name: name, Detail: event.detail(), Time: shared.FmtTime(event.at), RiskLevel: level, RiskReasons: reasons})
	}
	return out
}

func tempExecArtifacts(dir string, scope model.SourceScope) []model.ExecArtifactItem {
	var out []model.ExecArtifactItem
	visited := 0
	limited := false
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			CollectionFileError(scope, path, err)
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
			CollectionFileError(scope, path, err)
			return nil
		}
		if info.Mode().Perm()&0o111 == 0 {
			return nil
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		detail := "临时目录可执行文件（不证明已运行）；mtime=" + shared.FmtTime(info.ModTime())
		if ok {
			detail += "；atime=" + shared.FmtTime(time.Unix(st.Atim.Unix()))
		}
		out = append(out, model.ExecArtifactItem{Source: dir, Name: path, Detail: detail, Time: shared.FmtTime(info.ModTime()), RiskLevel: model.RiskLow})
		return nil
	})
	if err != nil {
		CollectionFileError(scope, dir, err)
	} else if limited {
		scope.HitLimit(dir, len(out), "临时目录遍历或条目上限")
	} else if visited > 0 {
		scope.Read(dir, len(out), "")
	}
	return out
}

func procExecArtifacts(proc string, dirs []string, scope model.SourceScope) []model.ExecArtifactItem {
	entries, err := os.ReadDir(proc)
	if err != nil {
		CollectionFileError(scope, proc, err)
		return nil
	}
	var out []model.ExecArtifactItem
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
			CollectionFileError(scope, path, err)
			continue
		}
		level := model.RiskInfo
		for _, dir := range dirs {
			if strings.HasPrefix(target, dir+"/") {
				level = model.RiskMedium
				break
			}
		}
		if strings.HasSuffix(target, " (deleted)") {
			level = model.RiskHigh
		}
		if level != model.RiskInfo {
			out = append(out, model.ExecArtifactItem{Source: source, Name: target, Detail: "正在运行；PID=" + entry.Name(), RiskLevel: level})
		}
	}
	scope.Read(source, len(out), "无法读取的进程单独列出")
	return out
}

func collectJournalExecArtifacts(scope model.SourceScope) []model.ExecArtifactItem {
	const limit = 500
	data, status := readLinuxCommand(2<<20, "journalctl",
		"--no-pager", "-n", strconv.Itoa(limit+1), "-o", "short-iso", "_COMM=sudo", "+", "SYSLOG_IDENTIFIER=CRON", "+", "SYSLOG_IDENTIFIER=CROND")
	var out []model.ExecArtifactItem
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) > limit {
		if status.Status == model.SourceRead {
			status = model.SourceStatus{Status: model.SourceHitLimit, Count: limit, Detail: "日志条数上限"}
		}
		lines = lines[len(lines)-limit:]
	}
	scope.Record("journalctl (sudo/cron)", status.Status, status.Count, status.Detail)
	for _, line := range lines {
		_, cmd, found := strings.Cut(line, "COMMAND=")
		if !found {
			_, cmd, found = strings.Cut(line, " CMD (")
			cmd = strings.TrimSuffix(cmd, ")")
		}
		if found && cmd != "" {
			ts, _, _ := strings.Cut(line, " ")
			out = append(out, model.ExecArtifactItem{Source: "journalctl", Name: cmd, Detail: line, Time: ts, RiskLevel: model.RiskInfo})
		}
	}
	return out
}

func collectLinuxCommand(scope model.SourceScope, source string, limit int64, name string, args ...string) []byte {
	data, status := readLinuxCommand(limit, name, args...)
	scope.Record(source, status.Status, status.Count, status.Detail)
	return data
}

func readLinuxCommand(limit int64, name string, args ...string) ([]byte, model.SourceStatus) {
	binary, err := exec.LookPath(name)
	if err != nil {
		if os.IsPermission(err) || err == exec.ErrDot {
			return nil, model.SourceStatus{Status: model.SourceNoPermission, Detail: err.Error()}
		}
		return nil, model.SourceStatus{Status: model.SourceMissingDep, Detail: err.Error()}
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
		return data, model.SourceStatus{Status: model.SourceHitLimit, Count: len(data), Detail: fmt.Sprintf("命令输出超过 %d 字节", limit)}
	case ctx.Err() != nil:
		return data, model.SourceStatus{Status: model.SourceHitLimit, Count: len(data), Detail: "命令超时"}
	case strings.Contains(lower, "permission denied") || strings.Contains(lower, "operation not permitted") || strings.Contains(lower, "insufficient permissions") || strings.Contains(lower, "not seeing messages") || strings.Contains(lower, "you are currently not seeing"):
		return data, model.SourceStatus{Status: model.SourceNoPermission, Count: len(data), Detail: detail}
	case strings.Contains(lower, "no journal files were found") || strings.Contains(lower, "no such file or directory"):
		return data, model.SourceStatus{Status: model.SourceNotFound, Detail: detail}
	case err != nil:
		if state, ok := model.ClassifyFileErr(err); ok {
			if detail == "" {
				detail = err.Error()
			}
			return data, model.SourceStatus{Status: state, Detail: detail}
		}
		return data, model.SourceStatus{Status: model.SourceHitLimit, Count: len(data), Detail: fmt.Sprintf("命令未完整读取: %v %s", err, detail)}
	default:
		return data, model.SourceStatus{Status: model.SourceRead, Count: len(data), Detail: "字节"}
	}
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
