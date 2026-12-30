package host

import (
	"path/filepath"
	"strconv"
	"strings"

	"guardian/model"
)

// 本文件是防御绕过检测的判定逻辑，不带平台标签、不碰文件系统与注册表，
// 便于用样本数据验证。Linux 与 Windows 两侧的判据都放这里，平台文件只负责读取——
// 这两侧的分级理由需要互相参照才站得住（比如「防火墙被关」在哪一侧都得先回答
// 「这是攻击者干的，还是装机时就这样」），拆开写会各自漂移。
//
// 与 CollectHardening 的分工必须守住：加固审计回答「你没配」，本模块回答「有人给你关了」。
// 前者是建议，后者是入侵痕迹，混在一起会让真正的告警被一堆配置建议稀释。
// systemd 单元被 mask 已由 collectSystemdAdvanced 覆盖，此处不重复。

// selinuxMode 从 /etc/selinux/config 提取配置的模式（enforcing / permissive / disabled）。
func selinuxMode(content string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != "SELINUX" {
			continue
		}
		switch v = strings.ToLower(strings.TrimSpace(v)); v {
		case "enforcing", "permissive", "disabled":
			return v
		}
	}
	return ""
}

// selinuxVerdict 比对 SELinux 的配置模式与运行态，给出可疑度。
//
// 核心判据是两者不一致：配置写着 enforcing 而当前运行在 permissive，说明有人执行过
// setenforce 0。这个操作重启即失效，正是攻击者为了让载荷跑起来而临时放行的典型手法
// （T1562.001）——它比「配置里就写着 disabled」危险得多，后者往往只是运维图省事。
//
// runtimeEnforce 是 /sys/fs/selinux/enforce 的内容（"1" / "0"），空串表示该文件不存在，
// 即内核未启用 SELinux。
func selinuxVerdict(cfgMode, runtimeEnforce string) (int, string) {
	runtimeEnforce = strings.TrimSpace(runtimeEnforce)
	switch {
	case cfgMode == "enforcing" && runtimeEnforce == "0":
		return 70, "SELinux 配置为 enforcing 但当前运行在 permissive，有人执行过 setenforce 0（重启即恢复，典型的临时放行 T1562.001）"
	case cfgMode == "enforcing" && runtimeEnforce == "":
		// 配置要求强制，内核里却完全没有 SELinux：可能是改了引导参数 selinux=0。
		return 55, "SELinux 配置为 enforcing 但内核未启用（/sys/fs/selinux 不存在），需核实引导参数是否被加了 selinux=0"
	case cfgMode == "permissive":
		return 25, "SELinux 配置为 permissive，仅告警不拦截，需确认是否为有意设置"
	case cfgMode == "disabled":
		return 20, "SELinux 配置为 disabled，强制访问控制未生效"
	}
	return 0, ""
}

// apparmorVerdict 判定 AppArmor 是否被卸掉了 profile。
//
// 模块已加载（enabled 为 Y）却一个 profile 都没有，等于装了锁不挂：正常发行版
// 启用 AppArmor 时至少会带上若干默认 profile。profileCount 为 0 说明它们被 aa-teardown
// 或逐个 aa-disable 卸掉了。
func apparmorVerdict(enabled string, profileCount int) (int, string) {
	if strings.TrimSpace(strings.ToUpper(enabled)) != "Y" {
		return 0, ""
	}
	if profileCount == 0 {
		return 60, "AppArmor 已启用但没有任何 profile 处于加载状态，疑似被 aa-teardown/aa-disable 整体卸载（T1562.001）"
	}
	return 0, ""
}

// apparmorReadVerdict 结合读取状态判定 AppArmor profile 是否被卸载。
// 容器内未挂载 securityfs（ENOENT）或非 root 无权限读取（EACCES）时 profiles 不可读，
// 不可将「读不到」当成「0 个 profile（被卸载）」。
func apparmorReadVerdict(enabled, profilesBody string, state model.SourceState) (int, string) {
	if state != model.SourceRead {
		return 0, ""
	}
	n := 0
	for _, l := range strings.Split(profilesBody, "\n") {
		if strings.TrimSpace(l) != "" {
			n++
		}
	}
	return apparmorVerdict(enabled, n)
}

// histDisableHits 在 shell 启动脚本内容里找禁用命令历史的手法（T1070.003）。
//
// 只做精确的键值比对，不用子串包含：HISTSIZE=10000 里含有 "0"，
// 按包含匹配会把每台正常机器都报成痕迹清除，而误报会让人学会忽略这个维度。
func histDisableHits(content string) []string {
	var hits []string
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		line = strings.TrimSpace(line)

		if strings.HasPrefix(line, "unset ") {
			for _, f := range strings.Fields(strings.TrimPrefix(line, "unset ")) {
				if f == "HISTFILE" || f == "HISTSIZE" || f == "HISTFILESIZE" {
					hits = append(hits, "unset "+f)
				}
			}
			continue
		}
		// set +o history / set +H 关闭当前 shell 的历史记录。
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "set" {
			if (fields[1] == "+o" && len(fields) >= 3 && fields[2] == "history") || fields[1] == "+H" {
				hits = append(hits, line)
				continue
			}
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "HISTFILE":
			if v == "/dev/null" || v == "" {
				hits = append(hits, "HISTFILE="+v)
			}
		case "HISTSIZE", "HISTFILESIZE":
			if v == "0" {
				hits = append(hits, k+"=0")
			}
		}
	}
	return hits
}

// journaldStorageVerdict 判定 systemd-journald 的日志持久化是否被关掉。
// Storage=none 表示日志不落盘也不转发，重启后全部消失——正常运维没有理由这么配。
func journaldStorageVerdict(storage string) (int, string) {
	switch strings.ToLower(strings.TrimSpace(storage)) {
	case "none":
		return 65, "journald 配置 Storage=none，系统日志完全不保存，重启后无痕（T1562.002）"
	case "volatile":
		return 35, "journald 配置 Storage=volatile，日志仅存于内存，重启即丢失，不利于事后取证"
	}
	return 0, ""
}

// journaldStorage 从 journald.conf 提取 Storage 的取值。
func journaldStorage(content string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && strings.EqualFold(strings.TrimSpace(k), "Storage") {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// criticalLogs 需要检查是否被清空的日志，按「为 0 字节有多不正常」分级。
//
// 分级的依据是这个文件在一台正常运行的机器上会不会自然为空：
// wtmp 只要有人登录过就有内容，为 0 基本只能是被 truncate；
// btmp 可能从未记录任何失败登录，不以空文件作为清除证据。
var criticalLogs = []struct {
	path  string
	score int
	note  string
}{
	{"/var/log/wtmp", 70, "登录会话记录被清空（有人登录过就不该为空）"},
	{"/var/log/audit/audit.log", 70, "auditd 审计日志被清空"},
	{"/var/log/secure", 60, "认证日志被清空"},
	{"/var/log/auth.log", 60, "认证日志被清空"},
	{"/var/log/messages", 55, "系统日志被清空"},
	{"/var/log/syslog", 55, "系统日志被清空"},
	{"/var/log/cron", 40, "计划任务日志被清空"},
	{"/var/log/lastlog", 30, "最后登录记录为空（也可能是新装系统）"},
}

// logTruncVerdict 判定一个 0 字节的日志文件有多可疑。
//
// rotatedRecently 是关键的降噪输入：logrotate 刚转过一轮时，新建的日志文件本来就是
// 0 字节。不做这个区分的话，每台按天轮转日志的机器都会在轮转后的那几分钟里
// 被报成「日志被清空」——这类必然发生的误报比漏报更能摧毁一个检测项的可信度。
func logTruncVerdict(path string, rotatedRecently bool) (int, string) {
	return logTruncVerdictInEnv(path, rotatedRecently, false)
}

// logTruncVerdictInEnv 在 logTruncVerdict 基础上考虑运行环境：
// 容器基础镜像默认带 0 字节的 wtmp/lastlog 且不会产生交互式登录会话，
// 因此容器内这两个文件为空属正常现象；其余关键日志（如 auth.log、audit.log）在容器内被清空仍告警。
func logTruncVerdictInEnv(path string, rotatedRecently, inContainer bool) (int, string) {
	base := filepath.ToSlash(path)
	if inContainer && (base == "/var/log/wtmp" || base == "/var/log/lastlog") {
		return 0, ""
	}
	for _, c := range criticalLogs {
		if c.path != base {
			continue
		}
		if rotatedRecently {
			return 0, ""
		}
		return c.score, c.note + "（0 字节，且未发现近期轮转记录，疑似 T1070.002 清除痕迹）"
	}
	return 0, ""
}

// ── 防火墙被关 ────────────────────────────────────────────────────────────────

// fwProfile 一个 Windows 防火墙配置文件（profile）的状态。
//
// Present 与 Enabled 必须分开：读不到注册表值时 Windows 按「启用」处理（EnableFirewall
// 缺失即默认开启），把读失败当成 Enabled=false 会让每台注册表权限受限的机器都报高危。
type fwProfile struct {
	Name    string // 中文档名：域 / 专用 / 公用
	Present bool   // 成功读到了 EnableFirewall
	Enabled bool   // EnableFirewall != 0
}

// firewallOffVerdict 判定 Windows 防火墙是否是被人关掉的（而不是「你没配」）。
//
// 这一项此前只以加固审计的形式存在（CollectHardeningWin 的「防火墙全部启用」，18 分、
// 措辞是「建议整改」）。那个归类对不上真实场景：勒索软件落地后的第一条命令往往就是
// netsh advfirewall set allprofiles state off，紧接着才是横向移动和加密。信号本来在，
// 却和几十条配置建议排在一起，实际排查时没人会注意到——所以这里要以入侵痕迹的身份
// 再报一次，而不是把加固审计的分数调高（那会让真正只是没配防火墙的机器也变成高危）。
//
// 分级依据是「三个 profile 是不是一起倒的」：在控制面板里点关闭只影响当前网络类型
// 对应的那一个 profile，域/专用/公用同时为关基本只能是命令行或脚本做的。
// 单个 profile 被关则常见得多（用户为了让某个服务能连通而临时放行），不能同罪。
func firewallOffVerdict(profiles []fwProfile) (int, string) {
	var off, known []string
	for _, p := range profiles {
		if !p.Present {
			continue
		}
		known = append(known, p.Name)
		if !p.Enabled {
			off = append(off, p.Name)
		}
	}
	if len(off) == 0 {
		return 0, ""
	}
	// 提示第三方套件这条不是客套：它是唯一能解释「防火墙合法关闭」的路径，
	// 不写出来，装了企业级安全套件的机器上这条高危会被当成误报而连带否掉整个维度。
	const suffix = "。若本机装有接管防火墙的第三方安全套件，此项可能属正常配置，需结合杀软状态确认"
	if len(off) == len(known) && len(known) > 1 {
		return 75, "Windows 防火墙的全部 " + strconv.Itoa(len(known)) + " 个配置（" +
			strings.Join(off, "、") + "）都处于关闭状态，与 netsh advfirewall set allprofiles state off 的效果一致" +
			"（勒索/横向移动前的标准动作 T1562.004）" + suffix
	}
	return 45, "Windows 防火墙的「" + strings.Join(off, "、") + "」配置被关闭（T1562.004）" + suffix
}

// ufwEnabled 从 /etc/ufw/ufw.conf 提取 ENABLED 的取值（yes / no，空串表示没读到）。
func ufwEnabled(content string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && strings.EqualFold(strings.TrimSpace(k), "ENABLED") {
			return strings.ToLower(strings.Trim(strings.TrimSpace(v), `"'`))
		}
	}
	return ""
}

// fwStoppedVerdict 判定一个已安装的 Linux 防火墙是否被停掉了。
//
// 与 auditd 那条同一个思路：查的是「装了却不跑」而不是「没装」。没装防火墙是运维债，
// 由 CollectHardening 出建议；装了 firewalld 又把它停掉，是有人动过手。
func fwStoppedVerdict(product string, running bool) (int, string) {
	if running {
		return 0, ""
	}
	return 60, "已安装 " + product + " 但进程不在运行，主机防火墙未生效（攻击者停用防火墙以便回连与横向移动 T1562.004）"
}

// ufwHasUserRules 判断 /etc/ufw/user.rules 里有没有用户配置过的规则。
//
// 这是 ufw 这一侧唯一能把「被人关了」和「装了没配」分开的证据。ufw 不像 firewalld
// 有常驻进程，照搬「装了却不跑」的判据会命中每一台装了 ufw 的机器——它加载完规则就
// 退出，本来就不该有进程。而 ENABLED=no 又正好是刚装上时的默认值，单看它同样分不清。
// 配过规则却把总开关关掉，才是有人动过手的样子。
//
// 判据只认 ### RULES ### 与 ### END RULES ### 之间的 -A 行。这对标记是 ufw 自己写文件时
// 生成的，用户规则一定落在里面，骨架部分一定落在外面——比按链名前缀匹配可靠得多：
// ufw 的内建链里就有 ufw-user-limit 和 ufw-user-logging-input，某些版本的模板会把它们
// 的规则直接写进 LOGGING / RATE LIMITING 段。照前缀匹配，那些版本上每一台装了 ufw
// 却没启用的机器都会稳定报一条 55 分——检测项会先失去可信度，再失去人。
func ufwHasUserRules(content string) bool {
	inRules := false
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "### RULES ###"):
			inRules = true
			continue
		case strings.HasPrefix(line, "### END RULES ###"):
			inRules = false
			continue
		}
		if !inRules || line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// 段内除了 -A 规则行，只会有 ufw 自己写的 "### tuple ###" 注释。
		if strings.HasPrefix(line, "-A ") || strings.HasPrefix(line, "-I ") {
			return true
		}
	}
	return false
}

// ufwDisabledVerdict 判定 ufw 是不是被人关掉的（而不是装上没配）。
func ufwDisabledVerdict(enabled string, hasUserRules bool) (int, string) {
	if strings.TrimSpace(enabled) != "no" {
		return 0, ""
	}
	if !hasUserRules {
		// 装了没配是运维债，归 CollectHardening 出建议，本模块只报入侵痕迹。
		return 0, ""
	}
	return 55, "ufw 配置了用户规则，但总开关被置为 ENABLED=no，防火墙整体失效" +
		"（配过又关掉，不是装上没配 T1562.004）"
}

// ── 安全模式 / 救援模式 ──────────────────────────────────────────────────────

// userWritableDirs 普通用户或落地载荷能直接写入的目录（小写片段）。
//
// 攻击者的二进制几乎必然落在这几个位置之一：往 System32 写需要先提权，而提了权之后
// 更省事的做法是直接改服务配置，不必再搬文件。
var userWritableDirs = []string{
	`\users\`, `\documents and settings\`, `\appdata\`, `\temp\`, `\tmp\`,
	`\programdata\`, `\public\`, `\downloads\`, `\windows\temp\`, `\perflogs\`,
	`\$recycle.bin\`, `\recycler\`, `\inetpub\`, `\wwwroot\`,
}

// systemImageDirs Windows 自带组件与规范安装的第三方软件所在的目录（小写片段）。
//
// Program Files 一并算进来：往那里写要管理员权限，而合法的备份、加密、EDR 软件
// 确实会把自己加进安全模式白名单——那是这个机制的正当用途，不是痕迹。
//
// windows defender 那条是实机验证逼出来的：Defender 的平台更新机制把 MsMpEng.exe 放在
// ProgramData\Microsoft\Windows Defender\Platform\<版本>\ 下，而 ProgramData 本身是载荷的
// 常见落地点。不给它放行，每台 Windows 都会稳定报出一条「WinDefend 指向用户可写目录」——
// 必然误报，抵消掉整条判据。
//
// 放行范围写到 windows defender 这一层，不是停在 \programdata\microsoft\：后者会把
// C:\ProgramData\Microsoft\<任意名>.exe 一并放行，而「取个微软味的目录名」正是绕过
// 目录白名单最省事的做法。逼出这条例外的只有 Defender 一个，例外就只开到它。
var systemImageDirs = []string{
	`\windows\system32\`, `\windows\syswow64\`, `\systemroot\system32\`,
	`\windows\winsxs\`, `\windows\servicing\`, `\windows\microsoft.net\`,
	`\program files\`, `\program files (x86)\`,
	`\programdata\microsoft\windows defender\`,
}

// normalizeImagePath 把服务的 ImagePath 收拾成可比对的小写路径。
//
// 这个值的形态很杂：可能带引号、带命令行参数、用 %SystemRoot% 或 \SystemRoot\ 或
// \??\ 开头、正反斜杠混用。不统一就没法判断它落在哪个目录，而判断错的方向是漏报——
// 解析失败会让路径看起来「不在系统目录里」，于是每个服务都成了可疑项。
func normalizeImagePath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// 带引号时可执行文件路径就是引号内那段，后面全是参数。
	if strings.HasPrefix(s, `"`) {
		if end := strings.Index(s[1:], `"`); end >= 0 {
			s = s[1 : 1+end]
		} else {
			s = strings.TrimPrefix(s, `"`)
		}
	} else if i := strings.Index(strings.ToLower(s), ".exe "); i >= 0 {
		// 无引号时按 .exe 切，不能按第一个空格切：
		// "C:\Program Files\X\y.exe -k" 的路径里本身就有空格。
		s = s[:i+4]
	}
	s = strings.ToLower(strings.ReplaceAll(s, "/", `\`))
	s = strings.TrimPrefix(s, `\??\`)
	s = strings.ReplaceAll(s, `%systemroot%`, `\windows`)
	s = strings.ReplaceAll(s, `%windir%`, `\windows`)
	// 盘符去掉，只留下从根开始的路径，这样 c:\windows\ 与 \systemroot\ 能同样比对。
	if len(s) >= 2 && s[1] == ':' {
		s = s[2:]
	}
	// 内核驱动的 ImagePath 多写成相对路径（"system32\DRIVERS\ndis.sys"），基准就是
	// %SystemRoot%。不补前缀的话它们看起来都不在系统目录里——实测 Windows 11 的
	// SafeBoot\Network 有 16 项是这个写法，会全部误报成可疑。
	if !strings.HasPrefix(s, `\`) {
		s = `\windows\` + s
	}
	return s
}

// looksLikeDeviceClassGUID 判断白名单项名是不是设备类 GUID（形如 {8-4-4-4-12}）。
//
// SafeBoot 白名单里混着两类东西：服务名和设备安装类 GUID。后者是 Windows 用来
// 归类驱动的，出厂就有一大批，攻击者没有理由伪造成这个形态——真要在安全模式里
// 拉起自己的程序，得挂一个有 ImagePath 的服务。
func looksLikeDeviceClassGUID(name string) bool {
	s := strings.TrimSpace(name)
	if len(s) != 38 || s[0] != '{' || s[37] != '}' {
		return false
	}
	for i, c := range s[1:37] {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

// safeBootEntryVerdict 判定安全模式白名单里的一项是否是外来货。
//
// 手法（T1562.009）：把自己注册成服务、加进 SafeBoot\Minimal 白名单，再让机器重启进
// 安全模式——安全模式下几乎所有安全软件的服务和驱动都不加载，而白名单里的东西照常
// 启动。Snatch、REvil 等勒索家族公开用过这一手，因为它不需要对抗杀软，只需绕开它。
//
// 判据是「这一项指向的二进制落在哪个目录」，而不是「名字在不在一份出厂名单里」。
// 后者试过，不能用：Windows 11 的 SafeBoot\Network 有 150 项，名单永远补不全，实测
// 91 项里误报 48 项，连 camsvc（相机服务）都被判成高危——而系统更新会刷新正常项的
// 键写入时间，靠时间戳兜底同样救不回来。改看 ImagePath 之后，判据不再依赖任何清单：
// 出厂服务的二进制都在 System32 下，攻击者的不可能在那里（能往 System32 写就说明
// 已经提权，那时直接改服务配置比搬文件省事得多）。
//
// imagePath 为空表示这一项没有对应的服务键——那是驱动组名（"Boot Bus Extender"
// 这类）或设备类 GUID，不报：要在安全模式里拉起代码，必须有一个带 ImagePath 的服务。
func safeBootEntryVerdict(name, imagePath string, recentlyWritten bool) (int, string) {
	if strings.TrimSpace(name) == "" || looksLikeDeviceClassGUID(name) {
		return 0, ""
	}
	p := normalizeImagePath(imagePath)
	if p == "" {
		return 0, ""
	}
	for _, d := range systemImageDirs {
		if strings.Contains(p, d) {
			return 0, ""
		}
	}

	suffix := "（安全模式下安全软件的服务与驱动大部分不加载，而白名单内的照常启动，" +
		"是绕开杀软而非对抗杀软的做法 T1562.009，Snatch 等勒索家族惯用）"
	for _, d := range userWritableDirs {
		if strings.Contains(p, d) {
			if recentlyWritten {
				return 80, "安全模式白名单项「" + name + "」指向用户可写目录下的程序：" +
					imagePath + "，且该项最近被写入过" + suffix
			}
			return 65, "安全模式白名单项「" + name + "」指向用户可写目录下的程序：" + imagePath + suffix
		}
	}
	// 既不在系统目录也不在典型的可写目录，比如 D:\tools\x.exe。合法的第三方软件
	// 装到非默认盘就是这个样子，所以分数要低于上面那条，但仍值得看一眼。
	if recentlyWritten {
		return 45, "安全模式白名单项「" + name + "」指向非系统目录的程序：" +
			imagePath + "，且该项最近被写入过" + suffix
	}
	return 30, "安全模式白名单项「" + name + "」指向非系统目录的程序：" + imagePath +
		"，需确认是哪个软件加入的（T1562.009）"
}

// safeBootActiveVerdict 判定本次扫描是不是正跑在安全模式里。
//
// 这条的价值一半在「有人让这台机器进了安全模式」，另一半在「这份报告的可信度」：
// 安全模式下服务、驱动、计划任务大量不启动，进程列表、自启项、内存马这些维度会
// 大面积假阴性。不声明的话，一份在安全模式里跑出来的干净报告会被当成机器干净。
func safeBootActiveVerdict(option string) (int, string) {
	switch strings.ToLower(strings.TrimSpace(option)) {
	case "":
		return 0, ""
	case "network":
		return 80, "本机当前正运行在【带网络的安全模式】：安全软件的服务与驱动大部分不加载，" +
			"而网络可用——这是勒索软件加密前刻意营造的环境（T1562.009）。同时请注意：本次扫描的进程、自启、内存马等维度在此状态下会大面积漏报"
	default:
		return 75, "本机当前正运行在【安全模式】（" + option + "）：安全软件的服务与驱动大部分不加载（T1562.009）。" +
			"同时请注意：本次扫描的进程、自启、内存马等维度在此状态下会大面积漏报"
	}
}

// defaultTargetVerdict 判定 systemd 的默认启动目标是否被改成了救援/单用户模式。
//
// 这是 Windows 安全模式在 Linux 上的对应物：rescue.target 只起最小服务集，
// emergency.target 连文件系统都只挂 root 只读，两者都不会拉起审计、防火墙和安全代理。
// 把默认目标改成它们，等于让机器每次开机都进入无防护状态。
func defaultTargetVerdict(target string) (int, string) {
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "rescue.target", "runlevel1.target":
		return 70, "systemd 默认启动目标被设为 rescue.target（单用户/救援模式）：" +
			"开机只起最小服务集，审计、防火墙与安全代理都不会启动（T1562.009）"
	case "emergency.target":
		return 75, "systemd 默认启动目标被设为 emergency.target（紧急模式）：" +
			"开机仅挂载 root 且为只读，几乎没有任何服务启动，含全部安全防护（T1562.009）"
	}
	return 0, ""
}

// ── 安全软件被停用 ──────────────────────────────────────────────────────────

// secProduct 一款安全软件的识别信息。
//
// 收录以国内政企环境的实际装机率为准：这个维度此前只查 WinDefend，而装了 360 或
// 火绒的机器上 Defender 本来就是关的，于是「防御被禁用」在这类机器上既漏掉了真正
// 在跑的那款杀软被停用，又把常态误报成高危——两头都不准。
type secProduct struct {
	Service string   // 注册表 Services 下的键名
	Product string   // 中文产品名
	Procs   []string // 主进程名（小写，判断「设为自启却没在跑」）
}

// secProducts 需要检查是否被停用的安全软件。
//
// Windows Defender（WinDefend）不在这里：它由 defenderOffVerdict 单独判定，因为它
// 被关掉的原因和第三方杀软完全不同——多数情况是装了别的杀软之后系统自己让位的。
var secProducts = []secProduct{
	{"360rp", "360安全卫士（实时防护）", []string{"360rp.exe", "360tray.exe"}},
	{"360safe", "360安全卫士", []string{"360safe.exe", "360tray.exe"}},
	{"zhudongfangyu", "360主动防御", []string{"zhudongfangyu.exe"}},
	{"360antihacker", "360反黑加固", []string{"360antihacker64.exe", "360antihacker.exe"}},
	{"huorongsysmon", "火绒安全（系统监控）", []string{"hipstray.exe", "wsctrlsvc.exe"}},
	{"sysdiag", "火绒安全（内核驱动服务）", []string{"hipsdaemon.exe", "hipstray.exe"}},
	{"kislive", "金山毒霸", []string{"kxescore.exe", "kxetray.exe"}},
	{"kxescore", "金山毒霸（核心服务）", []string{"kxescore.exe"}},
	{"qqpcrtp", "腾讯电脑管家", []string{"qqpctray.exe", "qqpcrtp.exe"}},
	{"rsravmon", "瑞星杀毒", []string{"ravmond.exe", "rsmain.exe"}},
	{"ekrn", "ESET NOD32", []string{"ekrn.exe"}},
	{"avp", "卡巴斯基", []string{"avp.exe"}},
	{"klnagent", "卡巴斯基管理代理", []string{"klnagent.exe"}},
	{"mcshield", "McAfee", []string{"mcshield.exe"}},
	{"symantec antivirus", "赛门铁克", []string{"rtvscan.exe"}},
	{"sepmasterservice", "赛门铁克 SEP", []string{"ccsvchst.exe"}},
	{"tmlisten", "趋势科技", []string{"tmlisten.exe", "ntrtscan.exe"}},
	{"ntrtscan", "趋势科技（实时扫描）", []string{"ntrtscan.exe"}},
	{"vsserv", "Bitdefender", []string{"vsserv.exe"}},
	{"sophosagent", "Sophos", []string{"sophosui.exe"}},
	{"cbdefense", "Carbon Black EDR", []string{"cb.exe"}},
	{"csagent", "CrowdStrike Falcon", []string{"csfalconservice.exe"}},
	{"sentinelagent", "SentinelOne", []string{"sentinelagent.exe"}},
	{"edrsensor", "EDR 传感器", []string{"edrsensor.exe"}},
}

// secStartVerdict 判定一款已安装的安全软件是否被人为停用。
//
// Start 取值（注册表 Services\<名>\Start）：0=引导 1=系统 2=自动 3=手动 4=禁用。
//
// 两条判据的强度不同，必须分开给分：Start=4 是写进注册表的持久化改动，重启也不恢复，
// 只能是 sc config / 组策略做的；而「设为自启却没在跑」可能是崩溃或升级中的瞬时状态，
// 也可能是 taskkill——后者更常见，因为它最省事，但它够不上前者的确定性。
func secStartVerdict(product string, start uint64, running bool) (int, string) {
	switch {
	case start == 4:
		return 75, product + " 的服务被设为禁用（Start=4），重启后也不会启动，属持久化的防护停用（T1562.001）"
	case start <= 2 && !running:
		return 55, product + " 的服务配置为开机自启，但当前没有对应进程在运行，疑似被强行结束（T1562.001）；" +
			"也可能是崩溃或升级中，需现场确认"
	}
	return 0, ""
}

// defenderOffVerdict 在已知第三方杀软状态下重新判定 Defender 被关的严重性。
//
// 这是本模块在国内环境最要紧的一处降噪。装了 360、火绒、腾讯管家之后，Windows
// 会主动让 Defender 停下来（同机双实时防护会互相打架），DisableAntiSpyware=1 与
// WinDefend Start=4 就此成为装机常态。按原先的 75~80 分报，等于在国内政企机器上
// 制造一条必然出现的高危——而必然出现的高危会让人学会跳过整个「防御被禁用」维度，
// 连同真正的告警一起跳过。
//
// 反过来，第三方杀软一个都没在跑而 Defender 又被关掉，才是真的裸奔：这正是攻击者
// 想要的状态，也是原判据本来要抓的东西，此时分数不降。
func defenderOffVerdict(base int, reason string, activeThirdParty []string) (int, string) {
	if len(activeThirdParty) == 0 {
		return base, reason + "；本机未发现任何第三方杀软在运行，当前处于无实时防护状态"
	}
	// 25 分只求「记录在案」：它是取证时的背景信息，不该占用排查者的注意力。
	return 25, reason + "；但本机有第三方安全软件在运行（" + strings.Join(activeThirdParty, "、") +
		"），Defender 让位属正常现象，此项仅作背景记录"
}
