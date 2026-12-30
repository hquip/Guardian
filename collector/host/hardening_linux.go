//go:build linux

package host

import (
	"os"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectHardening Lynis 式系统加固审计：检查防火墙/审计/自动更新/fail2ban/tmp noexec/口令策略等，
// 产出加固建议项（收敛攻击面，非活动威胁，低/中危）。
func CollectHardening() []model.PersistenceItem {
	var out []model.PersistenceItem
	add := func(score int, name, reason string) {
		var r shared.RiskAccumulator
		r.Add(score, reason)
		out = append(out, shared.ScoredPersistence("加固审计", name, reason, "hardening", r))
	}

	fwActive := false
	if t := shared.RunCmd("iptables", "-S"); strings.Contains(t, "-A ") {
		fwActive = true
	}
	if !fwActive {
		if t := shared.RunCmd("nft", "list", "ruleset"); strings.Contains(t, "chain") && strings.Contains(t, "{") {
			fwActive = true
		}
	}
	if !fwActive {
		if t := shared.RunCmd("ufw", "status"); strings.Contains(strings.ToLower(t), "status: active") {
			fwActive = true
		}
	}
	if !fwActive {
		add(20, "防火墙未启用", "未检测到 iptables/nftables/ufw 活动规则，建议启用主机防火墙限制入站(尤其 SSH 只放行运维 IP)")
	}

	if !hbHasCmd("auditctl") && !hbExists("/sbin/auditd") && !hbExists("/usr/sbin/auditd") {
		add(15, "未安装 auditd", "系统未安装审计框架 auditd，建议安装以记录 execve/关键文件改动，便于事后取证")
	}
	if !hbHasCmd("fail2ban-client") && !hbExists("/etc/fail2ban/jail.conf") {
		add(25, "未安装 fail2ban", "未安装 fail2ban，而主机正遭 SSH 爆破，强烈建议安装自动封禁爆破源")
	}
	if !hbExists("/etc/apt/apt.conf.d/20auto-upgrades") && !hbExists("/etc/dnf/automatic.conf") {
		add(10, "未启用自动安全更新", "未配置自动安全更新(unattended-upgrades/dnf-automatic)，建议启用以及时修补漏洞")
	}

	tmpNoexec := false
	for _, line := range shared.ReadLinuxLines("/proc/mounts") {
		f := strings.Fields(line)
		if len(f) >= 4 && f[1] == "/tmp" && strings.Contains(f[3], "noexec") {
			tmpNoexec = true
		}
	}
	if !tmpNoexec {
		add(10, "/tmp 未挂载 noexec", "/tmp 未启用 noexec，攻击者可在临时目录直接执行落地载荷，建议挂载 noexec,nosuid,nodev")
	}

	for _, line := range shared.ReadLinuxLines("/etc/login.defs") {
		t := strings.Fields(strings.TrimSpace(line))
		if len(t) >= 2 && t[0] == "PASS_MAX_DAYS" && t[1] == "99999" {
			add(8, "口令永不过期", "PASS_MAX_DAYS=99999，口令永不过期，建议设为 90 天")
		}
	}
	return out
}

func hbHasCmd(name string) bool {
	return strings.TrimSpace(shared.RunCmd("sh", "-c", "command -v "+name)) != ""
}
func hbExists(p string) bool { _, err := os.Stat(p); return err == nil }
