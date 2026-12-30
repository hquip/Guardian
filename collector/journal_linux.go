//go:build linux

package collector

import (
	"os/exec"
	"strconv"
	"strings"

	"guardian/collector/shared"
)

// CollectJournalAuth 当系统无 auth.log/secure（仅 systemd-journald 二进制日志，现代精简系统/容器常见）时，
// 通过 journalctl 提取 SSH/sudo 认证事件，避免整段漏掉登录与提权记录。
func CollectJournalAuth(days int) []EventLogItem {
	if len(readLines("/var/log/auth.log")) > 0 || len(readLines("/var/log/secure")) > 0 {
		return nil // 已有文本认证日志，交给 collectAuthLog，避免重复
	}
	src := SourceFor(DimLogAudit, shared.PartSysLog)
	if _, err := exec.LookPath("journalctl"); err != nil {
		src.MissingDep("journalctl", "无文本认证日志且未找到 journalctl，无法读取 systemd 认证日志")
		return nil
	}
	since := strconv.Itoa(normDays(days)) + " days ago"
	var out []EventLogItem

	txt := runCmd("journalctl", "-q", "--no-pager", "--since", since, "-o", "short-iso", "_COMM=sshd")
	src.Read("journalctl (_COMM=sshd)", len(strings.Split(strings.TrimSpace(txt), "\n")), "")
	failCount := 0
	failures := failureTimes{}
	var lastFail string
	success := 0
	for _, line := range strings.Split(txt, "\n") {
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		switch {
		case strings.Contains(line, "Accepted "):
			if success < 40 {
				var r riskAccumulator
				r.add(15, "SSH 登录成功(journal)")
				if strings.Contains(line, "publickey") {
					r.add(10, "SSH 免密公钥登录")
				}
				out = append(out, newJournalEvent(line, "SSH 登录成功", r))
			}
			success++
		case strings.Contains(low, "failed password"), strings.Contains(low, "invalid user"), strings.Contains(low, "authentication failure"):
			failCount++
			lastFail = line
			_, at := parseAuthTime(line)
			failures.add(eventLoginIdentity(line), at)
		}
	}
	if failCount > 0 {
		var r riskAccumulator
		switch {
		case failCount >= 20:
			r.add(70, strconv.Itoa(failCount)+" 次登录失败(journal，疑似暴力破解)")
		case failCount >= 5:
			r.add(40, strconv.Itoa(failCount)+" 次登录失败(journal)")
		default:
			r.add(15, strconv.Itoa(failCount)+" 次登录失败(journal)")
		}
		event := newJournalEvent(lastFail, "登录失败/爆破", r)
		event.LoginFailures = failures.bursts()
		out = append(out, event)
	}

	n := 0
	for _, line := range strings.Split(runCmd("journalctl", "-q", "--no-pager", "--since", since, "-o", "short-iso", "_COMM=sudo"), "\n") {
		if line == "" || !strings.Contains(line, "COMMAND=") || n >= 30 {
			continue
		}
		n++
		var r riskAccumulator
		r.add(10, "sudo 执行命令(journal)")
		out = append(out, newJournalEvent(line, "sudo 提权命令", r))
	}

	n = 0
	for _, line := range strings.Split(runCmd("journalctl", "-q", "--no-pager", "--since", since, "-o", "short-iso", "_COMM=useradd"), "\n") {
		if n >= 20 || !strings.Contains(strings.ToLower(line), "new user:") {
			continue
		}
		var r riskAccumulator
		r.add(40, "journal 记录到新建用户")
		out = append(out, newJournalEvent(line, "新建用户", r))
		n++
	}
	return out
}

func newJournalEvent(line, cat string, r riskAccumulator) EventLogItem {
	ts, _ := parseAuthTime(line)
	it := EventLogItem{Time: ts, Channel: "journald", Category: cat, Detail: cleanLine(line)}
	it.RiskLevel, it.RiskScore, it.RiskReasons = r.result()
	return it
}
