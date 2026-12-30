//go:build linux

package collector

import (
	"os"
	"path/filepath"
	"strings"

	"guardian/collector/shared"
)

// CollectSSHExtra 是 SSH 取证的进阶补强（并入「自启/持久化」维度），覆盖红队常用但易被忽略的 SSH 后门点：
//  1. authorized_keys 选项前缀深度审计：command= 强制命令后门、environment= 环境注入、root 公钥无 from= 来源限制
//  2. SSH 登录触发脚本：/etc/ssh/sshrc 与 ~/.ssh/rc（每次登录自动执行，隐蔽后门）
//  3. sshd 主程序改动取证 + Ebury 类 libkeyutils 库劫持（窃取 SSH 凭据的经典后门）
func CollectSSHExtra(days int) []PersistenceItem {
	days = normDays(days)
	var out []PersistenceItem
	out = append(out, auditAuthorizedKeysOptions(days)...)
	out = append(out, collectSSHRC(days)...)
	out = append(out, sshdBinaryForensics(days)...)
	return out
}

// sshKeyOptions 提取 authorized_keys 行中 keytype 之前的选项串（无选项返回空）。
func sshKeyOptions(line string) string {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return ""
	}
	first := fields[0]
	if strings.HasPrefix(first, "ssh-") || strings.HasPrefix(first, "ecdsa") ||
		strings.HasPrefix(first, "sk-") || strings.HasPrefix(first, "sk@") {
		return ""
	}
	for _, kt := range []string{" ssh-", " ecdsa", " sk-", " sk@"} {
		if i := strings.Index(line, kt); i > 0 {
			return strings.TrimSpace(line[:i])
		}
	}
	return ""
}

// auditAuthorizedKeysOptions 审计每个用户 authorized_keys 行的选项前缀（command=/environment=/from=）。
func auditAuthorizedKeysOptions(days int) []PersistenceItem {
	var out []PersistenceItem
	for _, home := range homeDirs() {
		user := filepath.Base(home)
		isRoot := user == "root" || home == "/root"
		for _, name := range []string{"authorized_keys", "authorized_keys2"} {
			p := filepath.Join(home, ".ssh", name)
			for _, raw := range readLines(p) {
				line := strings.TrimSpace(raw)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				opts := sshKeyOptions(line)
				low := strings.ToLower(opts)
				var r riskAccumulator
				if strings.Contains(low, "command=") {
					r.add(30, "["+user+"] authorized_keys 含 command= 强制命令（核实是否反弹/后门）")
				}
				if strings.Contains(low, "environment=") {
					r.add(40, "["+user+"] authorized_keys 含 environment= 环境注入（可塞 LD_PRELOAD 等后门）")
				}
				if isRoot && !strings.Contains(low, "from=") {
					r.add(12, "root 公钥无 from= 来源限制（任意 IP 可用，建议加固）")
				}
				if len(r.reasons) > 0 {
					out = append(out, newPersist("SSH授权审计", user, truncate(line, 200), p, r))
				}
			}
		}
	}
	return out
}

// collectSSHRC 检测 SSH 登录触发脚本（每次登录都会执行，是隐蔽的登录后门点）。
func collectSSHRC(days int) []PersistenceItem {
	var out []PersistenceItem
	check := func(path, label string) {
		if _, err := os.Stat(path); err != nil {
			return
		}
		var r riskAccumulator
		r.add(35, label+" 存在：每次 SSH 登录都会执行（常见登录触发后门，核实内容）")
		body := readFileLimit(path, 4096)
		if hit, ok := matchAny(strings.ToLower(body), suspiciousCmd); ok {
			r.add(30, "内容含高危特征: "+strings.TrimSpace(hit))
		}
		if mt, _, ok := shared.FileTimes(path); ok && withinDays(mt, days) {
			r.add(15, "近期修改("+fmtTime(mt)+")")
		}
		out = append(out, newPersist("SSH登录脚本", filepath.Base(path), firstLine(body), path, r))
	}
	check("/etc/ssh/sshrc", "/etc/ssh/sshrc")
	for _, home := range homeDirs() {
		check(filepath.Join(home, ".ssh", "rc"), "~/.ssh/rc")
	}
	return out
}

// sshdBinaryForensics sshd 主程序改动取证 + Ebury 类 libkeyutils 库劫持检测。
func sshdBinaryForensics(days int) []PersistenceItem {
	var out []PersistenceItem
	for _, p := range []string{"/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd"} {
		mt, ct, ok := shared.FileTimes(p)
		if !ok {
			continue
		}
		var r riskAccumulator
		if withinDays(mt, days) {
			r.add(45, "sshd 主程序近期被修改(mtime "+fmtTime(mt)+")，警惕被替换为记录凭据的后门 sshd")
		} else {
			r.add(3, "sshd 主程序（改动时间基线 "+fmtTime(mt)+"）")
		}
		if withinDays(ct, days) && ct.Unix() != mt.Unix() {
			r.add(25, "sshd inode 近期变更(ctime "+fmtTime(ct)+")，疑似被替换后回写时间")
		}
		out = append(out, newPersist("SSHD程序", filepath.Base(p), "mtime="+fmtTime(mt)+"  ctime="+fmtTime(ct), p, r))
		break
	}
	for _, raw := range readLines("/etc/ld.so.preload") {
		low := strings.ToLower(raw)
		if strings.Contains(low, "libkeyutils") || strings.Contains(low, "ssh") {
			var r riskAccumulator
			r.add(60, "ld.so.preload 注入 SSH/libkeyutils 相关库（Ebury 等 SSH 凭据窃取后门特征）")
			out = append(out, newPersist("SSH库劫持", "ld.so.preload", strings.TrimSpace(raw), "/etc/ld.so.preload", r))
		}
	}
	return out
}
