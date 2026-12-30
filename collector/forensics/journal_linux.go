//go:build linux

package forensics

import (
	"os/exec"
	"strconv"
	"strings"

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
	if len(shared.ReadLinuxLines("/var/log/auth.log")) > 0 || len(shared.ReadLinuxLines("/var/log/secure")) > 0 {
		return nil // 已有文本认证日志，交给 collectAuthLog，避免重复
	}
	src := shared.SourceFor(model.DimLogAudit, shared.PartSysLog)
	if _, err := exec.LookPath("journalctl"); err != nil {
		src.MissingDep("journalctl", "无文本认证日志且未找到 journalctl，无法读取 systemd 认证日志")
		return nil
	}
	since := strconv.Itoa(shared.NormDays(days)) + " days ago"
	var out []model.EventLogItem

	txt := shared.RunCmd("journalctl", "-q", "--no-pager", "--since", since, "-o", "short-iso", "_COMM=sshd")
	src.Read("journalctl (_COMM=sshd)", len(strings.Split(strings.TrimSpace(txt), "\n")), "")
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
	for _, line := range strings.Split(shared.RunCmd("journalctl", "-q", "--no-pager", "--since", since, "-o", "short-iso", "_COMM=sudo"), "\n") {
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
	for _, line := range strings.Split(shared.RunCmd("journalctl", "-q", "--no-pager", "--since", since, "-o", "short-iso", "_COMM=useradd"), "\n") {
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

func newJournalEvent(line, cat string, r shared.RiskAccumulator) model.EventLogItem {
	ts, _ := parseAuthTime(line)
	it := model.EventLogItem{Time: ts, Channel: "journald", Category: cat, Detail: shared.CleanLine(line)}
	it.RiskLevel, it.RiskScore, it.RiskReasons = r.Result()
	return it
}
