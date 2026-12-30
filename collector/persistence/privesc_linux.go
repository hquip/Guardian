//go:build linux

package persistence

import (
	"path/filepath"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectPrivEsc 采集本地提权/后门面（并入「自启/持久化」维度）：PAM 认证后门、危险文件 capabilities。
// 说明：SUID/SGID 提权文件由 persistence_linux.go 的 collectSuid 负责，这里不重复。
func CollectPrivEsc() []model.PersistenceItem {
	var out []model.PersistenceItem
	out = append(out, collectPamBackdoor()...)
	out = append(out, collectCapabilities()...)
	return out
}

// collectPamBackdoor 检测 PAM 认证后门。
// 注意降噪：Ubuntu/Debian 的 common-auth/account/password 末尾标准就有 "required pam_permit.so" 兜底，属正常；
// 真正的后门是 pam_permit 以 sufficient 控制出现在 auth（任何人直接通过）、或从可写目录加载 .so、或模块近期被改。
func collectPamBackdoor() []model.PersistenceItem {
	var out []model.PersistenceItem
	for _, p := range shared.GlobFiles("/etc/pam.d") {
		for _, raw := range shared.ReadLinuxLines(p) {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			low := strings.ToLower(line)
			fields := strings.Fields(low)
			var r shared.RiskAccumulator
			// pam_permit 作为 sufficient = 任何人直接通过认证（万能密码后门）；required(栈底兜底) 不报。
			if strings.Contains(low, "pam_permit.so") && len(fields) >= 2 {
				if fields[1] == "sufficient" && (fields[0] == "auth" || fields[0] == "account") {
					r.Add(60, "PAM "+fields[0]+" sufficient pam_permit.so（任何人直接通过认证，万能密码后门）")
				}
			}
			// pam_exec 在 auth 链调用外部命令（核实是否后门脚本）。
			if strings.Contains(low, "pam_exec.so") && len(fields) >= 1 && fields[0] == "auth" {
				r.Add(35, "PAM auth 链 pam_exec.so 调用外部命令（核实是否后门脚本）")
			}
			// 模块从用户可写目录加载（强后门特征）。
			if strings.Contains(low, ".so") &&
				(strings.Contains(low, "/tmp/") || strings.Contains(low, "/dev/shm/") || strings.Contains(low, "/var/tmp/") || strings.Contains(low, "/home/")) {
				r.Add(60, "PAM 模块从可写目录加载（典型后门特征）")
			}
			if len(r.Reasons) > 0 {
				out = append(out, shared.ScoredPersistence("PAM后门", filepath.Base(p), line, p, r))
			}
		}
	}
	// PAM 模块文件近期被修改（认证后门常替换/新增 .so）。
	for _, d := range []string{"/lib/security", "/lib64/security", "/usr/lib/security", "/usr/lib/x86_64-linux-gnu/security"} {
		for _, p := range shared.GlobFiles(d) {
			mt, _, ok := shared.FileTimes(p)
			if !ok {
				continue
			}
			if shared.WithinDays(mt, shared.ForensicRecentDays) {
				var r shared.RiskAccumulator
				r.Add(40, "PAM 模块近期被修改(mtime "+shared.FmtTime(mt)+")，疑似认证后门植入")
				out = append(out, shared.ScoredPersistence("PAM模块", filepath.Base(p), "mtime="+shared.FmtTime(mt), p, r))
			}
		}
	}
	return out
}

// capLegitFiles 自带 capability 的常见合法程序（网络诊断/多媒体 helper），降噪跳过。
var capLegitFiles = map[string]bool{
	"gst-ptp-helper": true, "ping": true, "ping6": true, "mtr-packet": true,
	"traceroute6.iputils": true, "dumpcap": true, "arping": true, "clockdiff": true,
	"fping": true, "fping6": true, "rlogin": true, "rcp": true, "rsh": true,
}

// collectCapabilities 通过 getcap 找出带【可本地提权到 root】capability 的文件。
// 只计 cap_setuid/cap_sys_admin/cap_dac_* 等真正能拿 root 的能力；cap_net_*（网络能力，合法 helper 常见）不计高危，避免误报。
func collectCapabilities() []model.PersistenceItem {
	txt := shared.RunCmd("getcap", "-r", "/")
	if strings.TrimSpace(txt) == "" {
		return nil
	}
	highRisk := []string{
		"cap_setuid", "cap_setgid", "cap_dac_override", "cap_dac_read_search",
		"cap_sys_admin", "cap_sys_ptrace", "cap_sys_module", "cap_sys_rawio",
		"cap_fowner", "cap_chown",
	}
	var out []model.PersistenceItem
	for _, line := range strings.Split(txt, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		path := line
		if sp := strings.IndexAny(line, " \t"); sp > 0 {
			path = line[:sp]
		}
		base := filepath.Base(path)
		if capLegitFiles[base] {
			continue
		}
		low := strings.ToLower(line)
		var r shared.RiskAccumulator
		for _, c := range highRisk {
			if strings.Contains(low, c) {
				r.Add(40, "文件具备高危 capability "+c+"（可本地提权到 root，核实来源）")
				break
			}
		}
		if isTmpPath(path) || strings.HasPrefix(path, "/home/") {
			r.Add(25, "capability 文件位于用户可写目录")
		}
		if len(r.Reasons) == 0 {
			continue
		}
		out = append(out, shared.ScoredPersistence("文件能力", base, line, path, r))
	}
	return out
}
