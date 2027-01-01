//go:build linux

package forensics

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
	"guardian/rules"
)

// CollectJournalAuth 当系统无 auth.log/secure（仅 systemd-journald 二进制日志，现代精简系统/容器常见）时，
// 通过 journalctl 提取 SSH/sudo 认证事件，避免整段漏掉登录与提权记录。
func CollectJournalAuth(days int) []model.EventLogItem {
	return collectJournalAuth(days, nil)
}

func collectJournalAuth(days int, observe rules.SigmaObserver) []model.EventLogItem {
	src := shared.SourceFor(model.DimLogAudit, shared.PartSysLog)
	if hasTextAuthLog([]string{"/var/log/auth.log", "/var/log/secure"}, src) {
		return nil
	}
	binary, err := exec.LookPath("journalctl")
	if err != nil {
		if os.IsPermission(err) || errors.Is(err, exec.ErrDot) {
			src.NoPermission("journalctl", err.Error())
		} else {
			src.MissingDep("journalctl", err.Error())
		}
		return nil
	}
	since := strconv.Itoa(shared.NormDays(days)) + " days ago"
	var out []model.EventLogItem

	read := func(comm string) string { return readAuthJournal(binary, since, comm, src) }
	txt := read("sshd")
	failCount := 0
	failures := shared.FailureTimes{}
	var lastFail string
	success := 0
	for _, line := range strings.Split(txt, "\n") {
		if line == "" {
			continue
		}
		observeSigmaJournal(observe, line)
		low := strings.ToLower(line)
		switch {
		case strings.Contains(line, "Accepted "):
			if success < 40 {
				var r shared.RiskAccumulator
				r.Add(15, "SSH 登录成功(journal)")
				if strings.Contains(line, "publickey") {
					r.Add(10, "SSH 免密公钥登录")
				}
				out = append(out, newJournalEvent(line, "SSH 登录成功", r))
			}
			success++
		case strings.Contains(low, "failed password"), strings.Contains(low, "invalid user"), strings.Contains(low, "authentication failure"):
			failCount++
			lastFail = line
			_, at := parseAuthTime(line)
			failures.Add(shared.EventLoginIdentity(line), at)
		}
	}
	if failCount > 0 {
		var r shared.RiskAccumulator
		switch {
		case failCount >= 20:
			r.Add(70, strconv.Itoa(failCount)+" 次登录失败(journal，疑似暴力破解)")
		case failCount >= 5:
			r.Add(40, strconv.Itoa(failCount)+" 次登录失败(journal)")
		default:
			r.Add(15, strconv.Itoa(failCount)+" 次登录失败(journal)")
		}
		event := newJournalEvent(lastFail, "登录失败/爆破", r)
		event.LoginFailures = failures.Bursts()
		out = append(out, event)
	}

	n := 0
	for _, line := range strings.Split(read("sudo"), "\n") {
		observeSigmaJournal(observe, line)
		if line == "" || !strings.Contains(line, "COMMAND=") || n >= 30 {
			continue
		}
		n++
		var r shared.RiskAccumulator
		r.Add(10, "sudo 执行命令(journal)")
		out = append(out, newJournalEvent(line, "sudo 提权命令", r))
	}

	n = 0
	for _, line := range strings.Split(read("useradd"), "\n") {
		observeSigmaJournal(observe, line)
		if n >= 20 || !strings.Contains(strings.ToLower(line), "new user:") {
			continue
		}
		var r shared.RiskAccumulator
		r.Add(40, "journal 记录到新建用户")
		out = append(out, newJournalEvent(line, "新建用户", r))
		n++
	}
	return out
}

func hasTextAuthLog(paths []string, src model.SourceScope) bool {
	for _, path := range paths {
		n, err := shared.VisitLinuxLines(path, func(string) bool { return false })
		if err != nil {
			if !os.IsNotExist(err) {
				src.Record(path, model.SourceNoPermission, n, "无法读取认证日志："+err.Error())
			}
			continue
		}
		if n != 0 {
			return true
		}
	}
	return false
}

func readAuthJournal(binary, since, comm string, src model.SourceScope) string {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "--no-pager", "--since", since, "-o", "short-iso", "_COMM="+comm)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.WaitDelay = time.Second
	stderr := boundedCommandOutput{limit: 4096}
	cmd.Stderr = &stderr
	data, err := cmd.Output()
	source := "journalctl (_COMM=" + comm + ")"
	detail := strings.TrimSpace(string(stderr.data))
	lower := strings.ToLower(detail)
	switch {
	case ctx.Err() != nil || errors.Is(err, exec.ErrWaitDelay):
		src.HitLimit(source, 0, "journalctl 超时")
	case strings.Contains(lower, "permission denied") || strings.Contains(lower, "operation not permitted") ||
		strings.Contains(lower, "insufficient permissions") || strings.Contains(lower, "not seeing"):
		src.NoPermission(source, detail)
	case err != nil || detail != "":
		src.Unavailable(source, strings.TrimSpace(strings.Join([]string{detail, journalErrorText(err)}, " ")))
	default:
		src.Read(source, strings.Count(string(data), "\n"), "")
	}
	return string(data)
}

func journalErrorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func newJournalEvent(line, cat string, r shared.RiskAccumulator) model.EventLogItem {
	ts, _ := parseAuthTime(line)
	it := model.EventLogItem{Time: ts, Channel: "journald", Category: cat, Detail: shared.CleanLine(line)}
	it.RiskLevel, it.RiskScore, it.RiskReasons = r.Result()
	return it
}
