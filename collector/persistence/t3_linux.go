//go:build linux

package persistence

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectT3 第三梯队补全：sudo 提权/CVE、最近装包、cron 补全、进程 capabilities、sysctl 加固。
func CollectT3() []model.PersistenceItem {
	var out []model.PersistenceItem
	out = append(out, collectSudoAudit()...)
	out = append(out, collectRecentPackages()...)
	out = append(out, collectCronExtra()...)
	out = append(out, collectProcCaps()...)
	out = append(out, collectSysctl()...)
	return out
}

// collectSudoAudit sudo 版本已知 CVE + sudoers 的 NOPASSWD/可提权命令。
func collectSudoAudit() []model.PersistenceItem {
	var out []model.PersistenceItem
	ver := shared.RunCmd("sudo", "--version")
	if ver != "" {
		v := shared.FirstLine(ver)
		if maj, min, patch, p, ok := parseSudoVer(v); ok {
			cmp := func(a, b, c, d int) int { // 比较 (maj,min,patch,p) 与 a.b.c p d
				for _, pair := range [][2]int{{maj, a}, {min, b}, {patch, c}, {p, d}} {
					if pair[0] != pair[1] {
						if pair[0] < pair[1] {
							return -1
						}
						return 1
					}
				}
				return 0
			}
			var r shared.RiskAccumulator
			if cmp(1, 9, 5, 2) < 0 {
				r.Add(55, "sudo "+v+" 低于 1.9.5p2，存在 Baron Samedit 堆溢出本地提权(CVE-2021-3156)")
			} else if cmp(1, 8, 28, 0) < 0 {
				r.Add(45, "sudo "+v+" 低于 1.8.28，存在 -u#-1 本地提权(CVE-2019-14287)")
			}
			if len(r.Reasons) > 0 {
				out = append(out, shared.ScoredPersistence("sudo提权", "sudo 版本", v, "/usr/bin/sudo", r))
			}
		}
	}
	files := []string{"/etc/sudoers"}
	files = append(files, shared.GlobFiles("/etc/sudoers.d")...)
	for _, p := range files {
		for _, raw := range shared.ReadLinuxLines(p) {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "Defaults") {
				continue
			}
			low := strings.ToLower(line)
			if !strings.Contains(low, "nopasswd") {
				continue
			}
			var r shared.RiskAccumulator
			r.Add(20, "sudoers 含 NOPASSWD 免密提权项")
			if strings.Contains(low, "all") && strings.Contains(low, "(all") {
				r.Add(25, "NOPASSWD: ALL（免密可执行任意命令，等价 root）")
			}
			for _, sh := range []string{"bash", "sh ", "/sh", "vi", "vim", "less", "more", "awk", "find", "python", "perl", "nmap", "env"} {
				if strings.Contains(low, sh) {
					r.Add(25, "NOPASSWD 指向 shell/解释器/GTFOBins，可逃逸提权")
					break
				}
			}
			out = append(out, shared.ScoredPersistence("sudo提权", filepath.Base(p), line, p, r))
		}
	}
	return out
}

// parseSudoVer 从 "Sudo version 1.9.9p1" 解析 (major,minor,patch,p)。
func parseSudoVer(line string) (maj, min, patch, p int, ok bool) {
	i := strings.LastIndex(strings.ToLower(line), "version")
	if i < 0 {
		return
	}
	s := strings.TrimSpace(line[i+len("version"):])
	s = strings.Fields(s + " ")[0]
	ppart := ""
	if j := strings.IndexByte(s, 'p'); j >= 0 {
		ppart = s[j+1:]
		s = s[:j]
	}
	nums := strings.Split(s, ".")
	atoi := func(x string) int { n, _ := strconv.Atoi(x); return n }
	if len(nums) >= 1 {
		maj = atoi(nums[0])
	}
	if len(nums) >= 2 {
		min = atoi(nums[1])
	}
	if len(nums) >= 3 {
		patch = atoi(nums[2])
	}
	p = atoi(ppart)
	ok = maj > 0
	return
}

// collectRecentPackages 从 dpkg.log 找近 days 天新安装/升级的软件包（攻击者落地工具留痕）。
func collectRecentPackages() []model.PersistenceItem {
	days := shared.ForensicRecentDays
	var out []model.PersistenceItem
	cnt := 0
	for _, lf := range []string{"/var/log/dpkg.log", "/var/log/dpkg.log.1"} {
		for _, line := range shared.ReadLinuxLines(lf) {
			f := strings.Fields(line)
			if len(f) < 4 {
				continue
			}
			if f[2] != "install" {
				continue // 只看新安装
			}
			// 行首日期 YYYY-MM-DD
			ds := f[0]
			if !withinDateDays(ds, days) {
				continue
			}
			if cnt >= 60 {
				break
			}
			cnt++
			var r shared.RiskAccumulator
			r.Add(12, "近 "+strconv.Itoa(days)+" 天新安装软件包(dpkg)，核实是否运维行为")
			pkg := f[3]
			low := strings.ToLower(pkg)
			for _, t := range []string{"nmap", "netcat", "ncat", "socat", "proxychains", "frpc", "frp", "tor", "masscan", "hydra", "john", "tcpdump"} {
				if strings.Contains(low, t) {
					r.Add(35, "安装了攻击/横向常用工具: "+pkg)
					break
				}
			}
			out = append(out, shared.ScoredPersistence("最近装包", pkg, line, lf, r))
		}
	}
	return out
}

// withinDateDays 判断 "YYYY-MM-DD" 是否在最近 days 天内（按日期字符串比较，足够日志粒度）。
func withinDateDays(ds string, days int) bool {
	if len(ds) < 10 {
		return false
	}
	cutoff := time.Now().AddDate(0, 0, -days).Format("2006-01-02")
	return ds[:10] >= cutoff
}

// collectCronExtra cron 补全：@reboot 任务、cron.allow/deny、at 队列。
func collectCronExtra() []model.PersistenceItem {
	var out []model.PersistenceItem
	paths := []string{"/etc/crontab"}
	paths = append(paths, shared.GlobFiles("/etc/cron.d")...)
	for _, base := range []string{"/var/spool/cron/crontabs", "/var/spool/cron"} {
		paths = append(paths, shared.GlobFiles(base)...)
	}
	for _, p := range paths {
		for _, raw := range shared.ReadLinuxLines(p) {
			line := strings.TrimSpace(raw)
			if !strings.HasPrefix(line, "@reboot") {
				continue
			}
			var r shared.RiskAccumulator
			r.Add(20, "@reboot 开机自启 cron 任务（持久化点，核实命令）")
			if hit, ok := shared.MatchAny(strings.ToLower(line), shared.SuspiciousCmd); ok {
				r.Add(40, "含高危特征: "+strings.TrimSpace(hit))
			}
			out = append(out, shared.ScoredPersistence("cron@reboot", filepath.Base(p), line, p, r))
		}
	}
	if _, err := os.Stat("/etc/cron.deny"); err == nil {
		if _, err2 := os.Stat("/etc/cron.allow"); err2 != nil {
			// 仅 cron.deny 存在属常见，不报
		}
	}
	return out
}

// dangerousCaps 进程有效能力里需关注的位（可本地提权/读任意文件）。
var dangerousCaps = map[int]string{
	21: "CAP_SYS_ADMIN", 16: "CAP_SYS_MODULE", 19: "CAP_SYS_PTRACE",
	7: "CAP_SETUID", 6: "CAP_SETGID", 1: "CAP_DAC_OVERRIDE", 2: "CAP_DAC_READ_SEARCH",
}

// collectProcCaps 检测【非 root】进程却持有危险有效能力(CapEff)的情况（setcap 后门/能力提权）。
func collectProcCaps() []model.PersistenceItem {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []model.PersistenceItem
	cnt := 0
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		data, err := os.ReadFile("/proc/" + e.Name() + "/status")
		if err != nil {
			continue
		}
		realUID, capEff := -1, uint64(0)
		name := ""
		for _, line := range strings.Split(string(data), "\n") {
			switch {
			case strings.HasPrefix(line, "Name:"):
				name = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
			case strings.HasPrefix(line, "Uid:"):
				f := strings.Fields(line)
				if len(f) >= 2 {
					realUID, _ = strconv.Atoi(f[1])
				}
			case strings.HasPrefix(line, "CapEff:"):
				f := strings.Fields(line)
				if len(f) >= 2 {
					capEff, _ = strconv.ParseUint(f[1], 16, 64)
				}
			}
		}
		if realUID <= 0 || capEff == 0 {
			continue // 只看非 root 且有有效能力的进程
		}
		var hits []string
		for bit, cn := range dangerousCaps {
			if (capEff>>uint(bit))&1 == 1 {
				hits = append(hits, cn)
			}
		}
		if len(hits) == 0 {
			continue
		}
		if cnt >= 40 {
			break
		}
		cnt++
		var r shared.RiskAccumulator
		r.Add(35, "非 root 进程(uid="+strconv.Itoa(realUID)+")持有危险能力 "+strings.Join(hits, ",")+"（能力提权/后门嫌疑）")
		out = append(out, shared.ScoredPersistence("进程能力", name+" (PID "+e.Name()+")", "CapEff="+strings.Join(hits, ","), "/proc/"+e.Name(), r))
	}
	return out
}

// collectSysctl 检测关键安全加固 sysctl 被关闭。
func collectSysctl() []model.PersistenceItem {
	checks := []struct{ path, key, bad, why string }{
		{"/proc/sys/kernel/kptr_restrict", "kptr_restrict", "0", "内核指针未限制（便于内核漏洞利用）"},
		{"/proc/sys/kernel/yama/ptrace_scope", "yama.ptrace_scope", "0", "ptrace 无限制（便于进程注入/凭据窃取）"},
		{"/proc/sys/kernel/dmesg_restrict", "dmesg_restrict", "0", "dmesg 未限制（信息泄露）"},
		{"/proc/sys/kernel/modules_disabled", "modules_disabled", "", ""},
	}
	var out []model.PersistenceItem
	for _, c := range checks {
		if c.bad == "" {
			continue
		}
		b, err := os.ReadFile(c.path)
		if err != nil {
			continue
		}
		val := strings.TrimSpace(string(b))
		if val != c.bad {
			continue
		}
		var r shared.RiskAccumulator
		r.Add(15, "sysctl "+c.key+"="+val+"："+c.why)
		out = append(out, shared.ScoredPersistence("sysctl加固", c.key, c.key+"="+val, c.path, r))
	}
	return out
}
