//go:build linux

package persistence

import (
	"os"
	"path/filepath"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectBackdoorVariants 检测 Linux 隐形后门变种（借鉴 GScan/Sandfly）：
// sshd 被替换为脚本 wrapper、进程伪装内核线程、登录脚本里的 strace/键盘记录偷密码。
func CollectBackdoorVariants() []model.PersistenceItem {
	var out []model.PersistenceItem
	out = append(out, detectSshdWrapper()...)
	out = append(out, detectKthreadMasquerade()...)
	out = append(out, detectStracePwSteal()...)
	return out
}

// detectSshdWrapper sshd 主程序应为 ELF；若变成脚本(#!) = 被替换为记录密码的 wrapper 后门。
func detectSshdWrapper() []model.PersistenceItem {
	var out []model.PersistenceItem
	for _, p := range []string{"/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd"} {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		buf := make([]byte, 4)
		n, _ := f.Read(buf)
		f.Close()
		if n < 4 {
			continue
		}
		if !(buf[0] == 0x7f && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F') {
			var r shared.RiskAccumulator
			r.Add(80, "sshd 主程序不是 ELF（疑似被替换为脚本 wrapper 记录明文密码的后门）")
			out = append(out, shared.ScoredPersistence("SSH后门", "sshd wrapper", p+" 头部: "+strings.TrimSpace(string(buf)), p, r))
		}
		break
	}
	return out
}

// detectKthreadMasquerade 真内核线程无 exe；若进程伪装成 [kworker]/[kthreadd] 等却有真实 exe = 伪装后门。
func detectKthreadMasquerade() []model.PersistenceItem {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []model.PersistenceItem
	for _, e := range entries {
		pid := e.Name()
		if !isAllDigits(pid) {
			continue
		}
		comm := ""
		if c, e2 := os.ReadFile("/proc/" + pid + "/comm"); e2 == nil {
			comm = shared.TrimLinuxLine(string(c))
		}
		low := strings.ToLower(comm)
		looksKthread := strings.HasPrefix(comm, "[") || strings.HasPrefix(low, "kworker") ||
			strings.HasPrefix(low, "kthread") || strings.HasPrefix(low, "ksoftirqd") ||
			strings.HasPrefix(low, "migration") || strings.HasPrefix(low, "rcu_") || strings.HasPrefix(low, "kswapd")
		if !looksKthread {
			continue
		}
		exe, err := os.Readlink("/proc/" + pid + "/exe")
		if err != nil || exe == "" {
			continue // 真内核线程读不到 exe，正常
		}
		var r shared.RiskAccumulator
		r.Add(75, "进程伪装成内核线程("+comm+")却有真实可执行文件 "+exe+"（恶意进程伪装规避排查）")
		out = append(out, shared.ScoredPersistence("进程伪装", comm+" (PID "+pid+")", "exe="+exe+" cmd="+shared.ProcCmdline(pid), "/proc/"+pid, r))
	}
	return out
}

// detectStracePwSteal 检测登录脚本/profile 里用 strace/script 偷取 SSH 明文密码的后门手法。
func detectStracePwSteal() []model.PersistenceItem {
	var out []model.PersistenceItem
	files := []string{"/etc/profile", "/etc/bash.bashrc", "/etc/ssh/sshrc"}
	files = append(files, shared.GlobFiles("/etc/profile.d")...)
	for _, home := range shared.LinuxHomeDirs() {
		files = append(files, home+"/.bashrc", home+"/.bash_profile")
	}
	for _, p := range files {
		for _, raw := range shared.ReadLinuxLines(p) {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			low := strings.ToLower(line)
			hit := (strings.Contains(low, "strace") && (strings.Contains(low, "sshd") || strings.Contains(low, "-e ") || strings.Contains(low, "read,write"))) ||
				(strings.Contains(low, "script ") && strings.Contains(low, "ssh"))
			if !hit {
				continue
			}
			var r shared.RiskAccumulator
			r.Add(60, "登录脚本含 strace/script 监听 SSH（疑似窃取明文密码后门）")
			out = append(out, shared.ScoredPersistence("凭据窃取后门", filepath.Base(p), line, p, r))
		}
	}
	return out
}
