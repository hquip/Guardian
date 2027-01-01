//go:build linux

package host

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"guardian/collector/forensics"
	"guardian/collector/shared"
	"guardian/model"
)

// CollectDefenseEvasion 检测 Linux 上的防御绕过与痕迹清除迹象：强制访问控制被关、
// 审计/日志服务被停、关键日志被清空、命令历史被禁用。
//
// 与 CollectHardening 的边界：那里回答「你没配防护」（加固建议），这里回答
// 「防护被人关掉了」（入侵痕迹）。同一台机器上「从未装过 auditd」和
// 「装了 auditd 但有人把它停了」是完全不同的两件事，前者是运维债，后者是现行犯。
func CollectDefenseEvasion() []model.PersistenceItem {
	src := shared.SourceFor(model.DimPersistence, "防御绕过")
	var out []model.PersistenceItem
	add := func(score int, name, location, reason string) {
		var r shared.RiskAccumulator
		r.Add(score, reason)
		out = append(out, shared.ScoredPersistence("防御被禁用", name, reason, location, r))
	}

	// 1. SELinux：配置与运行态比对。
	if cfg := selinuxMode(shared.ReadFileLimit("/etc/selinux/config", 64*1024)); cfg != "" {
		enforce := shared.ReadFileLimit("/sys/fs/selinux/enforce", 16)
		if score, reason := selinuxVerdict(cfg, enforce); score > 0 {
			add(score, "SELinux "+cfg, "/etc/selinux/config", reason)
		}
	}

	// 2. AppArmor：模块启用但 profile 被卸空。
	if enabled := shared.ReadFileLimit("/sys/module/apparmor/parameters/enabled", 16); strings.TrimSpace(enabled) != "" {
		profiles, state, detail := shared.ReadLinuxSnapshot("/sys/kernel/security/apparmor/profiles", 256*1024)
		src.Record("/sys/kernel/security/apparmor/profiles", state, 0, detail)
		if score, reason := apparmorReadVerdict(enabled, profiles, state); score > 0 {
			add(score, "AppArmor profile 被卸载", "/sys/kernel/security/apparmor/profiles", reason)
		}
	}

	// 3. auditd 已安装但没在运行。CollectHardening 查的是「没装」，这里查「装了却不跑」。
	auditInstalled := false
	for _, p := range []string{"/sbin/auditd", "/usr/sbin/auditd"} {
		if _, err := os.Stat(p); err == nil {
			auditInstalled = true
			break
		}
	}
	auditRunning := auditInstalled && procRunning("auditd")
	if auditInstalled && !auditRunning {
		score, reason := inactiveAuditdRisk(shared.ReadFileLimit("/proc/cmdline", 64*1024))
		add(score, "auditd 未运行", "/sbin/auditd", reason)
	}
	// 审计规则被清空：auditd 在跑但没有任何规则，等于开着录像机没装带子。
	if auditInstalled {
		empty, configured := auditRuleConfig("/etc/audit/audit.rules", "/etc/audit/rules.d", src, shared.ReadLinuxSnapshot, os.ReadDir)
		if empty {
			add(45, "auditd 规则为空", "/etc/audit/rules.d",
				"auditd 已安装但未配置任何审计规则，execve/关键文件改动不会被记录")
		} else if configured && auditRunning {
			body, state, detail := shared.RunLinuxSnapshotCommand(3*time.Second, "auditctl", "-l")
			src.Record("auditctl -l", state, 0, detail)
			if auditRuntimeRulesEmpty(body, state) {
				add(60, "auditd 运行规则为空", "auditctl -l", "auditd 正在运行，但内核未加载任何审计规则，需核查规则清空或加载失败")
			}
		}
	}

	// 4. rsyslog 已安装但没在运行。
	rsyslogInstalled := false
	for _, p := range []string{"/usr/sbin/rsyslogd", "/sbin/rsyslogd"} {
		if _, err := os.Stat(p); err == nil {
			rsyslogInstalled = true
			break
		}
	}
	if rsyslogInstalled && !procRunning("rsyslogd") {
		add(50, "rsyslogd 未运行", "/usr/sbin/rsyslogd",
			"已安装 rsyslog 但进程不在运行，系统日志停止落盘（T1562.002）")
	}

	// 5. journald 持久化被关。
	for _, p := range []string{"/etc/systemd/journald.conf", "/etc/systemd/journald.conf.d/99-guardian.conf"} {
		if s := journaldStorage(shared.ReadFileLimit(p, 64*1024)); s != "" {
			if score, reason := journaldStorageVerdict(s); score > 0 {
				add(score, "journald Storage="+s, p, reason)
			}
			break
		}
	}

	// 6. 关键日志被截断为 0 字节。
	inContainer := inContainerEnv()
	for _, c := range criticalLogs {
		fi, err := os.Stat(c.path)
		if err != nil || fi.IsDir() || fi.Size() != 0 {
			continue
		}
		if score, reason := logTruncVerdictInEnv(c.path, rotatedRecently(c.path), inContainer); score > 0 {
			add(score, "日志被清空: "+filepath.Base(c.path), c.path, reason)
		}
	}

	// 7. 命令历史被禁用。系统级脚本与各用户的 shell 配置都要看：
	// 只改自己 ~/.bashrc 是攻击者最省事的做法，只查 /etc 会全漏。
	files := []string{"/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/zsh/zshrc"}
	if entries, err := os.ReadDir("/etc/profile.d"); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".sh") {
				files = append(files, filepath.Join("/etc/profile.d", e.Name()))
			}
		}
	}
	for _, h := range shared.LinuxHomeDirs() {
		for _, n := range []string{".bashrc", ".bash_profile", ".profile", ".zshrc"} {
			files = append(files, filepath.Join(h, n))
		}
	}
	for _, f := range files {
		hits := histDisableHits(shared.ReadFileLimit(f, 512*1024))
		if len(hits) == 0 {
			continue
		}
		add(55, "命令历史被禁用: "+f, f,
			"shell 配置里禁用了命令历史（"+strings.Join(hits, "; ")+"），痕迹清除 T1070.003")
	}

	// 8. 防火墙被停。对应 Windows 侧的「防火墙被整体关闭」，两边同一个理由：
	// 关掉主机防火墙是回连与横向移动的前置动作，不该只作为一条加固建议出现。
	//
	// 只查有常驻进程的那些（firewalld/clamd 这类）。iptables/nftables 的规则条数
	// 故意不查：容器内本来就没有 netfilter 规则，按「规则为空」判会让每个容器
	// 都报一条高危，而这个工具跑在容器里是常态。
	if p, ok := anyExists("/usr/sbin/firewalld", "/usr/bin/firewalld"); ok {
		if score, reason := fwStoppedVerdict("firewalld", procRunning("firewalld")); score > 0 {
			add(score, "firewalld 未运行", p, reason)
		}
	}
	if _, ok := anyExists("/usr/sbin/ufw", "/usr/bin/ufw"); ok {
		enabled := ufwEnabled(shared.ReadFileLimit("/etc/ufw/ufw.conf", 64*1024))
		hasRules := ufwHasUserRules(shared.ReadFileLimit("/etc/ufw/user.rules", 512*1024)) ||
			ufwHasUserRules(shared.ReadFileLimit("/etc/ufw/user6.rules", 512*1024))
		if score, reason := ufwDisabledVerdict(enabled, hasRules); score > 0 {
			add(score, "ufw 被关闭", "/etc/ufw/ufw.conf", reason)
		}
	}

	// 9. 默认启动目标被改成救援/紧急模式——Windows 安全模式在 Linux 上的对应物。
	// 这两个 target 都不会拉起审计、防火墙和安全代理，等于让机器每次开机都进入无防护状态。
	if link, err := os.Readlink("/etc/systemd/system/default.target"); err == nil {
		target := filepath.Base(link)
		if score, reason := defaultTargetVerdict(target); score > 0 {
			add(score, "默认启动目标: "+target, "/etc/systemd/system/default.target", reason)
		}
	}

	// 10. 杀毒引擎装了却不跑。与 auditd/rsyslogd 那两条同构：查的是「装了被停」。
	if p, ok := anyExists("/usr/sbin/clamd", "/usr/bin/clamd", "/usr/sbin/clamonacc"); ok {
		if !procRunning("clamd") && !procRunning("clamonacc") {
			add(50, "ClamAV 未运行", p,
				"已安装 ClamAV 但 clamd/clamonacc 进程都不在运行，实时扫描未生效（T1562.001）")
		}
	}

	return out
}

// anyExists 返回第一个存在的路径。
//
// 「装没装」这个判断在本模块里出现多次，而各发行版把同一个二进制放在 /usr/sbin
// 还是 /usr/bin 并不统一——漏掉一个候选路径的后果是静默漏检，不是报错。
func anyExists(paths ...string) (string, bool) {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p, true
		}
	}
	return "", false
}

// procRunning 判断是否有指定 comm 名的进程在运行。
// 直读 /proc/*/comm 而不调用 pgrep/ps：这两个命令正是本模块要检测的那类攻击的挂钩目标。
func procRunning(name string) bool {
	return procRunningIn("/proc", name)
}

func procRunningIn(proc, name string) bool {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		dir := filepath.Join(proc, e.Name())
		if strings.TrimSpace(shared.ReadFileLimit(filepath.Join(dir, "comm"), 256)) == name {
			return true
		}
		if len(name) > 15 {
			exe, err := os.Readlink(filepath.Join(dir, "exe"))
			if err == nil && filepath.Base(exe) == name {
				return true
			}
		}
	}
	return false
}

func inactiveAuditdRisk(cmdline string) (int, string) {
	for rest := strings.TrimSpace(cmdline); rest != ""; {
		quoted := false
		end := strings.IndexFunc(rest, func(r rune) bool {
			if r == '"' {
				quoted = !quoted
			}
			return !quoted && (r == ' ' || r == '\t' || r == '\r' || r == '\n')
		})
		if end < 0 {
			end = len(rest)
		}
		if quoted {
			break
		}
		arg := strings.Trim(rest[:end], "\"")
		rest = strings.TrimSpace(rest[end:])
		if arg == "--" {
			break
		}
		if value, ok := strings.CutPrefix(arg, "audit="); ok {
			value = strings.Trim(value, "\"")
			if value == "0" || strings.EqualFold(value, "off") {
				return 25, "内核以 audit=" + value + " 引导，auditd 未运行符合该引导配置；审计链路仍未启用，请核实引导参数是否经授权"
			}
		}
	}
	return 60, "已安装 auditd 但进程不在运行，审计链路中断（攻击者停用审计以掩盖 execve 痕迹 T1562.002）"
}

func auditRuntimeRulesEmpty(body string, state model.SourceState) bool {
	return state == model.SourceRead && strings.TrimSpace(body) == "No rules"
}

func auditRuleConfig(main, dir string, src model.SourceScope, read func(string, int64) (string, model.SourceState, string),
	readDir func(string) ([]os.DirEntry, error)) (empty, configured bool) {
	hasRule := func(content string) bool {
		for _, l := range strings.Split(content, "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			// 清空、缓冲和失败模式属于审计子系统设置，不是匹配规则。
			switch strings.Fields(l)[0] {
			case "-D", "-b", "-f", "--backlog_wait_time":
				continue
			}
			return true
		}
		return false
	}
	readAny, incomplete := false, false
	readRules := func(path string) bool {
		body, state, detail := read(path, 512*1024)
		src.Record(path, state, 0, detail)
		readAny = readAny || state == model.SourceRead
		incomplete = incomplete || state != model.SourceRead && state != model.SourceNotFound
		return state == model.SourceRead && hasRule(body)
	}
	if readRules(main) {
		return false, true
	}
	entries, err := readDir(dir)
	if err != nil {
		forensics.CollectionFileError(src, dir, err)
		return readAny && !incomplete && os.IsNotExist(err), false
	}
	src.Read(dir, len(entries), "目录条目")
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".rules") {
			continue
		}
		if readRules(filepath.Join(dir, e.Name())) {
			return false, true
		}
	}
	return !incomplete, false
}

// rotatedRecently 判断日志文件是否刚被 logrotate 转过。
//
// 这是「日志为 0 字节」这条判据唯一的降噪手段：轮转刚发生时新日志本来就是空的。
// 同时兼容 logrotate 的两种命名（auth.log.1 / auth.log-20260826）。
func rotatedRecently(path string) bool {
	const window = 25 * time.Hour // 覆盖按天轮转 + 时区/延迟余量
	for _, pattern := range []string{path + ".*", path + "-*"} {
		matches, _ := filepath.Glob(pattern)
		for _, m := range matches {
			if fi, err := os.Stat(m); err == nil && time.Since(fi.ModTime()) < window {
				return true
			}
		}
	}
	return false
}
