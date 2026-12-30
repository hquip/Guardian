//go:build linux

package persistence

import (
	"os"
	"path/filepath"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectFilelessPersist 采集无文件/内存驻留与登录劫持（并入「自启/持久化」维度）：
// 可执行文件已删除仍在运行的进程、环境变量(LD_PRELOAD)与登录脚本(.bashrc/PROMPT_COMMAND/alias)后门。
func CollectFilelessPersist() []model.PersistenceItem {
	var out []model.PersistenceItem
	out = append(out, collectDeletedExeProcs()...)
	out = append(out, collectEnvHijack()...)
	return out
}

// collectDeletedExeProcs 遍历 /proc/*/exe，找出可执行文件已被删除仍在运行的进程
// （典型无文件落地后门：payload 落地执行后自删，进程驻留内存）。
func collectDeletedExeProcs() []model.PersistenceItem {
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
		exe, err := os.Readlink("/proc/" + pid + "/exe")
		if err != nil || !strings.Contains(exe, "(deleted)") {
			continue
		}
		realExe := strings.TrimSpace(strings.TrimSuffix(exe, "(deleted)"))
		cmd := shared.ProcCmdline(pid)
		var r shared.RiskAccumulator
		r.Add(55, "可执行文件已删除仍在运行（无文件落地/被删 payload 驻留内存）")
		low := strings.ToLower(realExe + " " + cmd)
		if isTmpPath(realExe) {
			r.Add(20, "原可执行路径在临时/可写目录")
		}
		if hit, ok := shared.MatchAny(low, shared.SuspiciousCmd); ok {
			r.Add(20, "命令行含高危特征: "+strings.TrimSpace(hit))
		}
		if hit, ok := shared.MatchAny(low, shared.MinerNames); ok {
			r.Add(25, "疑似挖矿: "+strings.TrimSpace(hit))
		}
		name := filepath.Base(realExe)
		out = append(out, shared.ScoredPersistence("无文件进程(deleted)", "PID "+pid+" "+name, "exe="+exe+"  cmd="+cmd, "/proc/"+pid, r))
	}
	return out
}

// collectEnvHijack 检测环境变量与登录脚本里的持久化后门。
func collectEnvHijack() []model.PersistenceItem {
	type spec struct{ path, label string }
	var files []spec
	files = append(files, spec{"/etc/environment", "全局环境变量"},
		spec{"/etc/profile", "全局登录脚本"}, spec{"/etc/bash.bashrc", "全局 bashrc"})
	for _, p := range shared.GlobFiles("/etc/profile.d") {
		files = append(files, spec{p, "全局登录脚本(profile.d)"})
	}
	for _, home := range shared.LinuxHomeDirs() {
		user := filepath.Base(home)
		for _, n := range []string{".bashrc", ".bash_profile", ".profile", ".zshrc", ".bash_aliases"} {
			files = append(files, spec{filepath.Join(home, n), "用户[" + user + "]登录脚本"})
		}
	}

	var out []model.PersistenceItem
	for _, sp := range files {
		for _, raw := range shared.ReadLinuxLines(sp.path) {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			low := strings.ToLower(line)
			var r shared.RiskAccumulator
			if strings.Contains(low, "ld_preload") {
				r.Add(55, "设置 LD_PRELOAD（用户态 Rootkit/库注入后门）")
			}
			if strings.Contains(low, "prompt_command") {
				r.Add(40, "PROMPT_COMMAND 后门（每次命令提示符自动执行）")
			}
			if strings.Contains(low, "/dev/tcp/") || strings.Contains(low, "bash -i") ||
				strings.Contains(low, "nc -e") || strings.Contains(low, "curl ") || strings.Contains(low, "wget ") {
				r.Add(45, "登录脚本含反弹/下载执行特征: "+line)
			}
			if strings.HasPrefix(low, "alias ") &&
				(strings.Contains(low, "ls=") || strings.Contains(low, "ps=") || strings.Contains(low, "netstat=") || strings.Contains(low, "ss=") || strings.Contains(low, "top=")) &&
				(strings.Contains(low, "grep -v") || strings.Contains(low, "egrep")) {
				r.Add(35, "alias 劫持系统命令隐藏痕迹: "+line)
			}
			if len(r.Reasons) > 0 {
				out = append(out, shared.ScoredPersistence("环境/登录劫持", sp.label, line, sp.path, r))
			}
		}
	}
	return out
}

// isAllDigits 判断字符串是否全为数字（用于过滤 /proc 下的 PID 目录）。
func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// isTmpPath 判断路径是否位于临时/可写目录。
func isTmpPath(p string) bool {
	return strings.HasPrefix(p, "/tmp/") || strings.HasPrefix(p, "/dev/shm/") || strings.HasPrefix(p, "/var/tmp/")
}
