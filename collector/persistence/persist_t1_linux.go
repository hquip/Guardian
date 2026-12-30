//go:build linux

package persistence

import (
	"os"
	"path/filepath"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectPersistT1 第一梯队持久化盲区取证：MOTD 登录后门、udev 规则后门、APT 钩子后门、systemd 进阶。
func CollectPersistT1() []model.PersistenceItem {
	var out []model.PersistenceItem
	out = append(out, collectMotdBackdoor()...)
	out = append(out, collectUdevBackdoor()...)
	out = append(out, collectAptHooks()...)
	out = append(out, collectSystemdAdvanced()...)
	return out
}

// stdMotd 发行版自带的标准 MOTD 脚本（如 50-motd-news 本就用 wget 拉新闻），未被篡改时不报。
var stdMotd = map[string]bool{
	"00-header": true, "10-help-text": true, "10-uname": true, "50-motd-news": true,
	"50-landscape-sysinfo": true, "80-esm": true, "80-livepatch": true, "85-fwupd": true,
	"88-esm-announce": true, "90-updates-available": true, "91-contract-ui-actions": true,
	"91-contract-ua-esm-status": true, "91-release-upgrade": true, "92-unattended-upgrades": true, "95-hwe-eol": true,
	"97-overlayroot": true, "98-fsck-at-reboot": true, "98-reboot-required": true,
}

// collectMotdBackdoor 检测 /etc/update-motd.d/ 登录脚本后门（每次 SSH 登录都会以 root 执行）。
func collectMotdBackdoor() []model.PersistenceItem {
	var out []model.PersistenceItem
	for _, p := range shared.GlobFiles("/etc/update-motd.d") {
		base := filepath.Base(p)
		body := shared.ReadFileLimit(p, 8192)
		low := strings.ToLower(body)
		std := stdMotd[base]
		recent := false
		if mt, _, ok := shared.FileTimes(p); ok && shared.WithinDays(mt, shared.ForensicRecentDays) {
			recent = true
		}
		if std && !recent {
			continue // 标准 motd 脚本且未近期改动 → 正常，跳过
		}
		var r shared.RiskAccumulator
		if recent {
			r.Add(30, "MOTD 登录脚本近期被修改，每次 SSH 登录以 root 执行（核实改动）")
		}
		if !std {
			r.Add(25, "非标准 MOTD 脚本（每次登录以 root 执行，核实来源）")
			if hit, ok := shared.MatchAny(low, shared.SuspiciousCmd); ok {
				r.Add(40, "MOTD 脚本含高危执行特征: "+strings.TrimSpace(hit))
			}
		}
		if strings.Contains(low, "/tmp/") || strings.Contains(low, "/dev/shm/") || strings.Contains(low, "/dev/tcp/") {
			r.Add(35, "MOTD 脚本含可写目录/反弹执行特征")
		}
		if len(r.Reasons) == 0 {
			continue
		}
		out = append(out, shared.ScoredPersistence("MOTD后门", base, shared.FirstLine(body), p, r))
	}
	return out
}

// collectUdevBackdoor 检测 udev 规则的 RUN+=/IMPORT{program} 后门（设备事件触发以 root 执行）。
func collectUdevBackdoor() []model.PersistenceItem {
	var out []model.PersistenceItem
	for _, dir := range []string{"/etc/udev/rules.d", "/run/udev/rules.d", "/lib/udev/rules.d", "/usr/lib/udev/rules.d"} {
		std := strings.HasPrefix(dir, "/lib/") || strings.HasPrefix(dir, "/usr/lib/")
		for _, p := range shared.GlobFiles(dir) {
			if !strings.HasSuffix(p, ".rules") {
				continue
			}
			for _, raw := range shared.ReadLinuxLines(p) {
				line := strings.TrimSpace(raw)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				low := strings.ToLower(line)
				if !strings.Contains(low, "run+=") && !strings.Contains(low, "run{program}") && !strings.Contains(low, "import{program}") {
					continue
				}
				var r shared.RiskAccumulator
				if strings.Contains(low, "/tmp/") || strings.Contains(low, "/dev/shm/") || strings.Contains(low, "/var/tmp/") || strings.Contains(low, "/home/") {
					r.Add(50, "udev 规则从可写目录执行程序（后门特征）")
				}
				if hit, ok := shared.MatchAny(low, shared.SuspiciousCmd); ok {
					r.Add(40, "udev 规则含高危特征: "+strings.TrimSpace(hit))
				}
				if !std {
					r.Add(15, "非发行版自带目录的 udev 规则执行外部程序")
				}
				if len(r.Reasons) == 0 {
					continue
				}
				out = append(out, shared.ScoredPersistence("udev后门", filepath.Base(p), line, p, r))
			}
		}
	}
	return out
}

// collectAptHooks 检测 APT 的 Pre-Invoke/Post-Invoke 钩子后门（apt update/install 时触发执行）。
func collectAptHooks() []model.PersistenceItem {
	var out []model.PersistenceItem
	for _, p := range shared.GlobFiles("/etc/apt/apt.conf.d") {
		for _, raw := range shared.ReadLinuxLines(p) {
			line := strings.TrimSpace(raw)
			low := strings.ToLower(line)
			if !strings.Contains(low, "pre-invoke") && !strings.Contains(low, "post-invoke") {
				continue
			}
			var r shared.RiskAccumulator
			if strings.Contains(low, "/tmp/") || strings.Contains(low, "/dev/shm/") || strings.Contains(low, "/home/") {
				r.Add(50, "APT 钩子从可写目录执行（后门特征）")
			}
			if hit, ok := shared.MatchAny(low, shared.SuspiciousCmd); ok {
				r.Add(40, "APT 钩子含高危特征: "+strings.TrimSpace(hit))
			}
			if len(r.Reasons) == 0 {
				continue
			}
			out = append(out, shared.ScoredPersistence("APT钩子", filepath.Base(p), line, p, r))
		}
	}
	return out
}

// stdGenerators systemd 自带的标准 generator（合法），不报。
var stdGenerators = map[string]bool{
	"systemd-gpt-auto-generator": true, "systemd-fstab-generator": true,
	"systemd-getty-generator": true, "systemd-cryptsetup-generator": true,
	"systemd-debug-generator": true, "systemd-rc-local-generator": true,
	"systemd-system-update-generator": true, "systemd-sysv-generator": true,
	"systemd-veritysetup-generator": true, "systemd-run-generator": true,
	"systemd-bless-boot-generator": true, "systemd-hibernate-resume-generator": true,
	"systemd-integritysetup-generator": true,
}

// benignMasks 云镜像/最小安装上常规被 mask 的单元（非攻击者行为），不报。
var benignMasks = map[string]bool{
	"apt-daily.service": true, "apt-daily.timer": true, "apt-daily-upgrade.service": true,
	"apt-daily-upgrade.timer": true, "ondemand.service": true, "motd-news.service": true,
	"motd-news.timer": true, "systemd-networkd-wait-online.service": true,
}

// secUnits 安全/审计类服务被 mask 时高危（攻击者掩盖痕迹）。
var secUnits = map[string]bool{
	"auditd.service": true, "auditd": true, "falcon-sensor.service": true,
	"osqueryd.service": true, "rsyslog.service": true, "apparmor.service": true,
	"systemd-journald.service": true, "sysstat.service": true, "fail2ban.service": true,
}

// collectSystemdAdvanced systemd 进阶：非标准 generator 后门 + 服务被 mask（指向 /dev/null）。
func collectSystemdAdvanced() []model.PersistenceItem {
	var out []model.PersistenceItem
	for _, dir := range []string{"/etc/systemd/system-generators", "/usr/local/lib/systemd/system-generators", "/etc/systemd/user-generators"} {
		for _, p := range shared.GlobFiles(dir) {
			base := filepath.Base(p)
			if stdGenerators[base] {
				continue // 标准 systemd generator，跳过
			}
			var r shared.RiskAccumulator
			r.Add(45, "非标准 systemd generator（开机/daemon-reload 时以 root 执行，隐蔽持久化点）")
			if mt, _, ok := shared.FileTimes(p); ok && shared.WithinDays(mt, shared.ForensicRecentDays) {
				r.Add(15, "近期创建("+shared.FmtTime(mt)+")")
			}
			out = append(out, shared.ScoredPersistence("systemd generator", base, p, p, r))
		}
	}
	for _, base := range []string{"/etc/systemd/system", "/run/systemd/system"} {
		for _, p := range shared.GlobFiles(base) {
			fi, err := os.Lstat(p)
			if err != nil || fi.Mode()&os.ModeSymlink == 0 {
				continue
			}
			if target, _ := os.Readlink(p); target != "/dev/null" {
				continue
			}
			name := filepath.Base(p)
			if benignMasks[name] {
				continue // 云镜像常规屏蔽，跳过
			}
			var r shared.RiskAccumulator
			if secUnits[name] {
				r.Add(70, "安全/审计服务被 mask（"+name+" 软链到 /dev/null，攻击者掩盖痕迹）")
			} else {
				r.Add(20, "systemd 单元被 mask（软链到 /dev/null，核实是否应禁用）")
			}
			out = append(out, shared.ScoredPersistence("systemd mask", name, "-> /dev/null", p, r))
		}
	}
	return out
}
