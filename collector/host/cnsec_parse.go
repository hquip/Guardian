package host

import (
	"sort"
	"strings"

	"guardian/collector/forensics"
	"guardian/collector/shared"
)

// 国产化 Linux 自研安全模块的识别与判定：银河麒麟 KYSEC、统信 UOS 签名校验、
// openEuler secDetector。
//
// 为什么现有的 CollectDefenseEvasion 不够：它查的是 SELinux / AppArmor / auditd，
// 这三样在国产化环境里往往不是主力防护。一台银河麒麟上真正拦住非法程序的是 KYSEC，
// 而 KYSEC 被 setstatus disable 之后，在现有报告里这台机器和一台正常机器长得
// 一模一样——整个防护层被关掉了，报告里一个字都没有。这个维度就是来补这个洞的。
//
// 本文件不带平台标签、不碰文件系统：判定逻辑要能在开发机上用样本验证。这一点在
// 这个模块上比别处更要紧——我们手里没有麒麟/统信/欧拉的实机，如果把解析写进
// 带 //go:build linux 的文件里，这些代码就永远只能靠上真机碰运气。
//
// 一条贯穿全文件的克制原则：**读到的如实呈现，拿不准的不下判定**。
// 国产化发行版的默认配置差异很大（服务器版 KYSEC 默认不开、三权分立默认关闭），
// 把「和我以为的默认值不一样」当成入侵痕迹，会在整个信创机房里刷屏。所以下面
// 只有「配置与运行态矛盾」「用户态与内核态矛盾」这类自证型判据敢进 high，
// 其余一律降级或只做陈述。

// distroFamily 国产化发行版家族。
type distroFamily string

const (
	distroKylin    distroFamily = "kylin"     // 银河麒麟（麒麟软件）
	distroKylinSec distroFamily = "kylinsec"  // 麒麟信安，与银河麒麟是两家公司
	distroUOS      distroFamily = "uos"       // 统信 UOS / deepin
	distroEuler    distroFamily = "openeuler" // openEuler 及其衍生
	distroOther    distroFamily = ""          // 非国产化或未识别
)

// linuxDistro 一次发行版识别的结果。
type linuxDistro struct {
	ID         string       // /etc/os-release 的 ID
	VersionID  string       // VERSION_ID
	PrettyName string       // PRETTY_NAME，没有时由 NAME + VERSION 拼出
	Family     distroFamily //
	// Evidence 识别依据，形如 "/etc/os-release ID=kylin"。
	// 记下来是因为国产化发行版之间互相衍生（欧拉系的下游会保留 openEuler 的痕迹），
	// 判错家族会连带查错安全模块，而报告里得能看出当时是凭什么判的。
	Evidence string
}

// IsDomestic 是否为已识别的国产化发行版。
func (d linuxDistro) IsDomestic() bool { return d.Family != distroOther }

// Label 中文名称，用于报告展示。
func (d linuxDistro) Label() string {
	switch d.Family {
	case distroKylin:
		return "银河麒麟"
	case distroKylinSec:
		return "麒麟信安"
	case distroUOS:
		return "统信 UOS"
	case distroEuler:
		return "openEuler 系"
	}
	if d.PrettyName != "" {
		return d.PrettyName
	}
	return "未识别发行版"
}

// parseOSRelease 解析 /etc/os-release 的键值对。
//
// 格式是 shell 变量赋值，值可能带引号也可能不带（ID=kylin 与 NAME="openEuler"
// 在同一个文件里并存是常态）。这里不做 shell 展开——真实文件里没有需要展开的写法，
// 而实现一个半吊子的展开器只会带来自己的 bug。
func parseOSRelease(content string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		if k != "" {
			out[k] = v
		}
	}
	return out
}

// distroMarkerFiles 发行版专属的标识文件。os-release 是主依据，这些是兜底：
// 部分国产化系统在定制过程中会把 os-release 的 ID 改成上游值（基于 CentOS 的
// 麒麟服务器版出现过 ID="centos"），这时只有这些文件还留着真实身份。
var distroMarkerFiles = []struct {
	path   string
	family distroFamily
}{
	{"/etc/kylin-release", distroKylin},
	{"/etc/.kyinfo", distroKylin}, // 麒麟的版本信息文件，桌面版与服务器版都有
	{"/etc/kylinsec-release", distroKylinSec},
	{"/etc/uos-release", distroUOS},
	{"/etc/deepin-version", distroUOS},
	{"/etc/openEuler-release", distroEuler},
	{"/etc/openEuler-latest", distroEuler},
}

// identifyDistro 从 os-release 与标识文件判断发行版家族。
//
// markers 是 distroMarkerFiles 里存在的那些路径（值为内容，可为空串——文件存在
// 本身就是证据，内容读不到不影响判断）。采集端负责探测存在性，这里只做判断。
func identifyDistro(osRelease map[string]string, markers map[string]string) linuxDistro {
	d := linuxDistro{
		ID:         strings.ToLower(osRelease["ID"]),
		VersionID:  osRelease["VERSION_ID"],
		PrettyName: osRelease["PRETTY_NAME"],
	}
	if d.PrettyName == "" {
		d.PrettyName = strings.TrimSpace(osRelease["NAME"] + " " + osRelease["VERSION"])
	}

	// os-release 的 ID / ID_LIKE 优先。ID_LIKE 也看，是因为国产化发行版的下游
	// 常写成 ID=<自己> ID_LIKE=openEuler，只看 ID 会把整条衍生链全判成未识别。
	idLike := strings.ToLower(osRelease["ID_LIKE"])
	for _, probe := range []struct {
		key, val string
	}{{"ID", d.ID}, {"ID_LIKE", idLike}} {
		for _, f := range []struct {
			needle string
			family distroFamily
		}{
			{"kylinsec", distroKylinSec},
			{"kylin", distroKylin},
			{"uos", distroUOS},
			{"uniontech", distroUOS},
			{"deepin", distroUOS},
			{"openeuler", distroEuler},
			{"euleros", distroEuler},
		} {
			// 按词匹配而不是子串：ID_LIKE 是空格分隔的列表，而 "kylin" 这类短词
			// 做子串匹配会被别的 ID 吞掉（"myopeneuler" 不该算 openEuler）。
			//
			// **上面这张表的顺序是判定的一部分，不能随意重排**：kylinsec 必须排在
			// kylin 之前。两者都是「kylin 加字母后缀」的形态（ID 写成 kylinv10 的
			// 麒麟是真实存在的），前缀规则本身区分不了，只有先试更具体的名字才能
			// 把麒麟信安和银河麒麟分开——是两家公司，安全模块也不是一套，判混了
			// 会去查错东西，而「查了什么都没找到」和「这台机器没有该模块」在报告里
			// 长得一模一样。TestIdentifyDistroOrderDependency 锁住这个依赖。
			if fieldOrPrefixMatch(probe.val, f.needle) {
				d.Family = f.family
				d.Evidence = "/etc/os-release " + probe.key + "=" + probe.val
				return d
			}
		}
	}

	// os-release 认不出来时看标识文件。顺序按 distroMarkerFiles，
	// 麒麟信安同样排在银河麒麟之前。
	for _, m := range distroMarkerFiles {
		if _, ok := markers[m.path]; ok {
			d.Family = m.family
			d.Evidence = "存在 " + m.path
			return d
		}
	}
	return d
}

// fieldOrPrefixMatch 判断空格分隔的列表里有没有以 needle 开头的一项。
//
// 卡在词首而不是做子串包含：ID_LIKE 是空格分隔的列表，"myopeneuler" 不该算作
// openEuler，"centos" 里的 "cent" 也不该被别的表项吞掉。这和浏览器那边的
// matchAttackTool（词首边界）、matchDomain（域名边界）是同一类约束——短标识符
// 做纯子串匹配一定会被长标识符吞掉，而这类错不报错、不崩溃，只是安静判错。
//
// 不卡词尾是必须的：麒麟的 ID 有写成 kylinv10 的，欧拉下游会写成 openeuler22。
// 代价是 kylinsec 也会命中 needle="kylin"，这只能靠调用方先试更具体的名字来解决，
// 见 identifyDistro 里那张表的顺序说明。
func fieldOrPrefixMatch(s, needle string) bool {
	for _, f := range strings.Fields(strings.ToLower(s)) {
		if strings.HasPrefix(f, needle) {
			return true
		}
	}
	return false
}

// kysecState 一次 KYSEC 状态读取的结果。
type kysecState struct {
	// Status 总开关：enable / softmode / disable，空串表示没读到。
	Status string
	// KernelInactive 表示内核直接报告关闭，且没有加载 KYSEC LSM。
	KernelInactive bool
	// Modules 子模块开关，键为规范化后的名字（exectl / netctl / fpro / kmod /
	// three / ppro），值为 on / off。
	Modules map[string]string
	// Unparsed 认不出的行。保留而不丢弃：麒麟各版本的 getstatus 输出格式有差异，
	// 静默吃掉认不出的行，等于把「这个版本我没看懂」伪装成「这台机器没这些功能」。
	Unparsed []string
}

// kysecModuleLabels 子模块的中文名与「关掉它意味着什么」。
//
// 只有前三项进判定：执行控制是 KYSEC 拦住非法程序的核心，文件保护和内核模块保护
// 分别挡住篡改与加载恶意驱动。三权分立和网络控制默认就是关的（普通部署不启用），
// 拿它们报警会在整个信创机房刷屏，所以只陈述不判定。
var kysecModuleLabels = []struct {
	key     string
	label   string
	meaning string // 空串表示只陈述、不进判定
}{
	{"exectl", "执行控制", "关掉后任何未标记白名单的程序都能执行，KYSEC 最核心的拦截能力失效"},
	{"fpro", "文件保护", "关掉后受保护文件可被改写"},
	{"kmod", "内核模块保护", "关掉后可加载任意内核模块，Rootkit 的常见入口"},
	{"ppro", "进程保护", ""},
	{"netctl", "网络控制", ""},
	{"three", "三权分立", ""},
}

// kysecKeyAliases 把 getstatus 各版本的字段名归一。
//
// 归一表写得比实际见过的格式宽，是有意的：这个模块拿不到实机验证，而认不出字段的
// 后果是「这台机器没开 KYSEC」——一个和「真的没开」无法区分的错误结论。多认几种
// 写法的代价只是几行表项。认不出的行会进 Unparsed，在报告里显式说出来。
var kysecKeyAliases = map[string]string{
	"kysec status": "status", "kysec_status": "status", "status": "status",
	"kysec": "status", "kysec state": "status",
	"selinux": "other", "apparmor": "other", "box": "other",
	"exec control": "exectl", "execctl": "exectl", "exectl": "exectl",
	"exec_control": "exectl", "execute control": "exectl",
	"net control": "netctl", "netctl": "netctl", "net_control": "netctl",
	"file protect": "fpro", "fpro": "fpro", "file_protect": "fpro",
	"kmod protect": "kmod", "kmod": "kmod", "kmod_protect": "kmod",
	"three protect": "three", "three_protect": "three", "three": "three",
	"process protect": "ppro", "ppro": "ppro", "process_protect": "ppro",
}

// parseKysecGetStatus 解析 getstatus 的输出。
//
// 输出是每行一项的 "名称: 取值"，7 行分别是总开关和 6 个子模块。解析写得宽松
// （冒号或多空格分隔都认、大小写不敏感、字段名走别名表），理由见 kysecKeyAliases。
func parseKysecGetStatus(out string) kysecState {
	st := kysecState{Modules: map[string]string{}}
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			// 没有冒号时按「最后一个空白分隔的字段是取值」拆。
			if i := strings.LastIndexAny(line, " \t"); i > 0 {
				k, v = line[:i], line[i+1:]
			} else {
				st.Unparsed = append(st.Unparsed, line)
				continue
			}
		}
		key := normalizeKysecKey(k)
		if key == "other" {
			continue
		}
		if key == "" {
			st.Unparsed = append(st.Unparsed, line)
			continue
		}
		if key == "status" {
			if s := normalizeKysecStatus(v); s != "" {
				st.Status = s
			} else {
				st.Unparsed = append(st.Unparsed, line)
			}
			continue
		}
		if s := normalizeOnOff(v); s != "" {
			st.Modules[key] = s
		} else {
			st.Unparsed = append(st.Unparsed, line)
		}
	}
	return st
}

// normalizeKysecKey 把字段名归一到 kysecKeyAliases 的键，认不出返回空串。
func normalizeKysecKey(k string) string {
	k = strings.ToLower(strings.TrimSpace(k))
	k = strings.Join(strings.Fields(k), " ") // 压掉连续空白
	k = strings.TrimSuffix(k, " status")
	if v, ok := kysecKeyAliases[k]; ok {
		return v
	}
	// "kysec exec control" 这类带前缀的写法。
	if rest := strings.TrimPrefix(k, "kysec "); rest != k {
		if v, ok := kysecKeyAliases[rest]; ok {
			return v
		}
	}
	return ""
}

// normalizeKysecStatus 把总开关的各种写法归一到 enable / softmode / disable。
//
// 麒麟文档里同一个状态有多个叫法：强制模式又叫 normal、enable、enabled；
// 软模式叫 softmode、soft、warning。归一是必须的——判定层要比对配置值和运行值，
// 一边是 "enabled" 一边是 "enable" 就会被判成不一致，凭空造出一条 high。
func normalizeKysecStatus(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.Trim(v, ".\"'")
	if s := kysecKernelStatus(v); s != "" {
		return s
	}
	switch v {
	case "enable", "enabled", "normal", "on", "1", "enforcing", "强制模式":
		return "enable"
	case "softmode", "soft", "soft mode", "warning", "warn", "permissive", "软模式", "警告模式":
		return "softmode"
	case "disable", "disabled", "off", "关闭":
		return "disable"
	}
	return ""
}

// kysecKernelStatus 使用 V10 SP3 的 kysec_getstatus(3) 状态值。
func kysecKernelStatus(v string) string {
	switch strings.TrimSpace(v) {
	case "0":
		return "disable"
	case "2":
		return "enable"
	case "4":
		return "softmode"
	}
	return ""
}

// normalizeOnOff 把子模块开关归一到 on / off，认不出返回空串。
func normalizeOnOff(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.Trim(v, ".\"'")
	switch v {
	case "on", "1", "enable", "enabled", "yes", "true", "开", "开启":
		return "on"
	case "off", "0", "disable", "disabled", "no", "false", "关", "关闭":
		return "off"
	}
	return ""
}

// parseKysecConf 解析 /etc/kysec/kysec.conf，返回下次启动时的总开关配置。
//
// 这个文件决定重启后的状态，而 getstatus 反映当前运行态。两者的差值就是
// 「有人临时关掉了 KYSEC」——和 SELinux 的 setenforce 0 完全同构，也是本模块
// 唯一敢进 high 的那类判据：它不依赖任何关于「默认应该是什么」的假设，
// 矛盾是机器自己说出来的。
func parseKysecConf(content string) (status string, found bool) {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.ToLower(strings.TrimSpace(k)) != "kysec_status" {
			continue
		}
		found = true
		if s := normalizeKysecStatus(v); s != "" {
			status = s
		}
	}
	return status, found
}

// grubKysecEnabled 判断 /etc/default/grub 的引导参数里还挂着 security=kysec。
//
// 摘掉这个参数是内核层面关闭 KYSEC，要重启才生效——比 setstatus disable 更彻底，
// 也更说明是有预谋的。但它**不能独立触发告警**：麒麟服务器版出厂默认就不带这个
// 参数（要 security-switch --set default 才开），在服务器机房里「没有这个参数」
// 是多数情况。所以它只在 KYSEC 明确处于启用配置时才作为佐证。
func grubKysecEnabled(content string) (enabled bool, found bool) {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k != "GRUB_CMDLINE_LINUX_SECURITY" && k != "GRUB_CMDLINE_LINUX" &&
			k != "GRUB_CMDLINE_LINUX_DEFAULT" {
			continue
		}
		found = true
		if strings.Contains(strings.ToLower(v), "security=kysec") {
			enabled = true
		}
	}
	return enabled, found
}

// cnsecFinding 一条国产化安全模块的判定结果。
//
// score 为 0 表示这是一条陈述（本机安全模块的状态清单），不是告警。这类条目
// 同样要进报告：在信创环境的应急/验收里，「KYSEC 开着、执行控制 on、内核模块
// 保护 off」本身就是要交付的内容，而且它让「没有告警」变得可信——否则读的人
// 无从区分「查了没问题」和「根本没查」。
type cnsecFinding struct {
	Name     string
	Location string
	Score    int
	Reasons  []string
	Summary  string // 状态摘要，进 PersistenceItem 的 Command 字段
}

// kysecVerdict 综合运行态、配置、引导参数与内核直读结果，给出 KYSEC 的判定。
//
// runtime 来自 getstatus（用户态工具），sysfs 来自 /sys/kernel/security/kysec/
// （内核直接导出）；工具无法提供总开关状态时，内核状态作为后备。两个来源都读并比对，理由和 parseProcNetSock 不用 netstat 一样：
// 用户态工具是 LD_PRELOAD 型挂钩的首选目标，而内核导出的文件绕不过去。
// 两者矛盾说明有人在中间做了手脚——这比任何单一读数都更能说明问题。
func kysecVerdict(runtime kysecState, confStatus string, confFound bool,
	grubEnabled, grubFound bool, sysfs map[string]string) cnsecFinding {

	f := cnsecFinding{Name: "银河麒麟 KYSEC", Location: "/etc/kysec/kysec.conf"}
	add := func(pts int, msg string) {
		f.Score += pts
		f.Reasons = append(f.Reasons, msg)
	}

	// 摘要先拼好：无论有没有告警，状态清单都要给出来。
	f.Summary = kysecSummary(runtime, confStatus, confFound, grubEnabled, grubFound)

	// 1. 运行态与配置矛盾。这是本模块最强的判据，也是唯一敢进 high 的那类：
	//    它不依赖「默认应该是什么」的假设，矛盾是机器自己说出来的。
	//    setstatus disable 重启即恢复，正是为了让载荷跑起来而临时放行的手法。
	if confFound && confStatus != "" && runtime.Status != "" && confStatus != runtime.Status && !runtime.KernelInactive {
		switch {
		case confStatus == "enable" && runtime.Status == "disable":
			add(70, "KYSEC 配置为 enable 但当前运行在 disable——需核查引导配置与运行期变更（如 setstatus disable，T1562.001）。"+
				"执行控制当前不生效")
		case confStatus == "enable" && runtime.Status == "softmode":
			add(60, "KYSEC 配置为 enable 但当前运行在 softmode（软模式）——需核查运行期变更（T1562.001），"+
				"违规操作只记日志不拦截")
		default:
			add(45, "KYSEC 配置值（"+confStatus+"）与当前运行态（"+runtime.Status+
				"）不一致，需核对引导配置与变更记录")
		}
	}

	// 2. 用户态工具与内核导出不一致。ppro 在 securityfs 里的值为 1 开、0 关，
	//    可以和 getstatus 的进程保护状态交叉验证。
	if sysPpro, ok := sysfs["ppro"]; ok {
		if want := normalizeOnOff(sysPpro); want != "" {
			if got, ok := runtime.Modules["ppro"]; ok && got != want {
				add(65, "getstatus 报告进程保护为 "+got+"，而内核导出的 /sys/kernel/security/kysec/ppro 是 "+
					want+"——用户态工具与内核状态不一致，需排查 getstatus 是否被替换或挂钩（T1562.001）")
			}
		}
	}

	// 3. 总开关处于非强制状态，且配置本身就是这样（不是被临时改的）。
	//    分数压在 medium 以下：交付时就关着 KYSEC 的麒麟机器大量存在，
	//    这是运维现状而不是入侵痕迹，混进 high 会稀释上面那两条。
	if runtime.Status != "" && f.Score == 0 {
		switch runtime.Status {
		case "disable":
			add(25, "KYSEC 当前处于 disable，执行控制、文件保护等全部不生效，需确认是否为交付时的设定")
		case "softmode":
			add(20, "KYSEC 当前处于 softmode（软模式），违规操作只记录不拦截")
		}
	}

	// 4. 总开关是 enable，但核心子模块被单独关掉。整体开着、单独摘掉执行控制，
	//    是绕过 KYSEC 又不惊动整体状态的做法。分数只给到 medium：各版本的默认
	//    子模块组合不同，我们无法断定「本该是 on」，这个判断得由熟悉该环境的人来下。
	if runtime.Status == "enable" {
		var off []string
		for _, m := range kysecModuleLabels {
			if m.meaning == "" {
				continue
			}
			if runtime.Modules[m.key] == "off" {
				off = append(off, m.label+"（"+m.meaning+"）")
			}
		}
		if len(off) > 0 {
			add(35, "KYSEC 总开关为 enable，但以下核心子模块被单独关闭："+strings.Join(off, "；")+
				"。需与该环境的交付基线核对是否为预期配置")
		}
	}

	// 5. 引导参数。只在 KYSEC 配置为启用时才提——服务器版默认不带这个参数，
	//    单独拿它报警会在信创机房里刷屏。
	if grubFound && !grubEnabled && confStatus == "enable" {
		add(20, "KYSEC 配置为 enable，但 /etc/default/grub 的引导参数里没有 security=kysec，"+
			"重启后内核层不会加载 KYSEC，需核实引导配置是否被改过")
	}

	if len(runtime.Unparsed) > 0 {
		// 「本工具没看懂这几行」和「这台机器没这些功能」必须能被区分。
		f.Reasons = append(f.Reasons, "getstatus 输出中有 "+shared.Itoa(len(runtime.Unparsed))+
			" 行本工具未能识别（"+forensics.TruncText(strings.Join(runtime.Unparsed, " | "), 160)+
			"），如涉及关键开关请人工执行 getstatus 复核")
	}
	return f
}

// kysecSummary 拼出 KYSEC 的状态摘要，无论有没有告警都会进报告。
func kysecSummary(runtime kysecState, confStatus string, confFound bool,
	grubEnabled, grubFound bool) string {

	parts := []string{"运行态=" + orUnknown(runtime.Status)}
	if confFound {
		parts = append(parts, "配置="+orUnknown(confStatus))
	} else {
		parts = append(parts, "配置=未读到 /etc/kysec/kysec.conf")
	}
	// 子模块按固定顺序输出，读的人才能在多台机器之间横向对比。
	var mods []string
	for _, m := range kysecModuleLabels {
		if v, ok := runtime.Modules[m.key]; ok {
			mods = append(mods, m.label+"="+v)
		}
	}
	if len(mods) > 0 {
		parts = append(parts, strings.Join(mods, " "))
	}
	if grubFound {
		if grubEnabled {
			parts = append(parts, "引导参数含 security=kysec")
		} else {
			parts = append(parts, "引导参数不含 security=kysec")
		}
	}
	return strings.Join(parts, " | ")
}

func orUnknown(s string) string {
	if s == "" {
		return "未读到"
	}
	return s
}

// cnSecService 国产化环境里值得关注的安全服务。
//
// 判据统一是「装了却没在跑」——和 CollectDefenseEvasion 里 auditd / rsyslog 那两条
// 同构，也是本模块少数不依赖发行版默认配置假设的判据：二进制文件在磁盘上，
// 说明这台机器部署过它；进程不在，说明它现在不工作。这两件事都是可观测的事实。
//
// 刻意不收第三方 EDR / 杀毒的进程名：那类产品的进程名版本间会变，而「没找到进程」
// 会被读成「EDR 被关了」——一个由我们的表过时导致的高危误报。
var cnSecServices = []struct {
	family  distroFamily
	procs   []string // /proc/*/comm 里的进程名
	paths   []string // 二进制路径，存在即视为已部署
	label   string
	score   int
	meaning string
}{
	{
		family: distroUOS, procs: []string{"deepin-elf-verify"},
		paths: []string{"/usr/bin/deepin-elf-verify", "/usr/sbin/deepin-elf-verify"},
		label: "统信 UOS ELF 签名校验（deepin-elf-verify）", score: 55,
		meaning: "已部署但进程不在运行，未签名的可执行文件将不再被拦截（T1562.001）",
	},
	{
		family: distroEuler, procs: []string{"secDetectord"},
		paths: []string{"/usr/bin/secDetectord", "/usr/sbin/secDetectord"},
		label: "openEuler secDetector 入侵检测", score: 50,
		meaning: "已部署但守护进程不在运行，系统级入侵检测事件不再产生（T1562.001）",
	},
	{
		family: distroKylin, procs: []string{"kysec-daemon", "kysecd"},
		paths: []string{"/usr/sbin/kysec-daemon", "/usr/bin/kysec-daemon", "/usr/sbin/kysecd", "/usr/bin/kysecd"},
		label: "银河麒麟 KYSEC 守护进程", score: 55,
		meaning: "已部署但进程不在运行，KYSEC 的用户态授权与审计链路中断（T1562.001）",
	},
}

// elfVerifyFinding 判定统信 UOS 的 ELF 签名校验状态。
//
// status / mode 来自 /usr/share/deepin-elf-verify/ 下的同名文件。这里**只陈述不判定**：
// 我们没有统信实机，也没有 mode 取值与放行级别的权威对照表，把猜出来的取值表写进
// 判定层，产出的会是一个既不报错也不崩溃、只是安静判错的结论。给出读到的原值 +
// 复核办法，比给出一个可能反了的结论有用。
//
// 唯一敢下的判定在 cnSecServices 里：服务装了却没在跑，这是可观测的事实。
func elfVerifyFinding(status, mode string, present bool) cnsecFinding {
	f := cnsecFinding{
		Name:     "统信 UOS ELF 签名校验",
		Location: "/usr/share/deepin-elf-verify/",
	}
	if !present {
		return f
	}
	f.Summary = "status=" + orUnknown(strings.TrimSpace(status)) +
		" mode=" + orUnknown(strings.TrimSpace(mode))
	f.Reasons = []string{
		"已发现 ELF 签名校验配置（" + f.Summary + "）。本工具不对取值下判定：" +
			"放行级别的取值含义随版本变化，请对照本单位的交付基线人工核对，" +
			"或在图形界面「安全中心 → 安全工具 → 应用安全」中确认当前是否仍为「仅允许签名应用」",
	}
	return f
}

// distroFinding 把发行版识别结果本身做成一条陈述（0 分）。
//
// 它不是告警，但每台机器上都要产出，包括识别为非国产化的那些。理由有两层：
//
//   - 「没查」和「查了没问题」必须能区分。一份在 Ubuntu 上跑出来的报告里，
//     如果国产化安全模块这一类完全不存在，读的人无从知道是哪一种。
//   - 更要紧的是它能暴露识别本身的错误。假如一台真实的麒麟被判成了 CentOS
//     （定制系统把 os-release 改成上游值的情况真实存在），不产出这一条，
//     这个误判就完全无声；产出了，熟悉现场的人一眼就能看出不对。
func distroFinding(d linuxDistro) cnsecFinding {
	f := cnsecFinding{Name: "操作系统识别", Location: "/etc/os-release"}
	name := d.PrettyName
	if name == "" {
		name = "未能读取系统标识"
	}
	f.Summary = name
	if d.ID != "" {
		f.Summary += "（ID=" + d.ID
		if d.VersionID != "" {
			f.Summary += " VERSION_ID=" + d.VersionID
		}
		f.Summary += "）"
	}
	if d.IsDomestic() {
		f.Reasons = []string{"识别为" + d.Label() + "，依据：" + d.Evidence +
			"。已按该发行版检查其自研安全模块；若与实际不符请以现场为准，" +
			"识别错误会导致检查了另一套并不存在的模块"}
		return f
	}
	f.Reasons = []string{"未识别为已知的国产化发行版（银河麒麟 / 麒麟信安 / 统信 UOS / openEuler 系），" +
		"KYSEC、ELF 签名校验等国产化专有安全模块本次未检查。" +
		"SELinux / AppArmor / auditd 等通用防护的状态见「防御被禁用」维度；" +
		"若本机实际是国产化系统（部分定制版会把 os-release 的 ID 改成上游发行版），" +
		"请人工执行 getstatus 复核 KYSEC 状态"}
	return f
}

// kysecNotFoundFinding 麒麟系机器上一条 KYSEC 状态都没读到时的声明。
//
// 这在麒麟上有两种可能：KYSEC 组件根本没装（服务器版为可选），或者本工具不是以
// 有权限的账号在跑。两者的处置完全相反——前者是「这台机器本来就没这层防护」，
// 后者是「这台机器的防护状态我们没看到」。让这个维度悄悄空着，等于把后者
// 伪装成前者。
func kysecNotFoundFinding() cnsecFinding {
	return cnsecFinding{
		Name:     "银河麒麟 KYSEC",
		Location: "/etc/kysec/kysec.conf",
		Summary:  "未读到任何 KYSEC 状态",
		Reasons: []string{"本机识别为麒麟系发行版，但 KYSEC 的三个来源都没读到内容" +
			"（getstatus 不可用、/etc/kysec/kysec.conf 与 /sys/kernel/security/kysec/ 均未读到）。" +
			"可能是未安装 KYSEC 组件（服务器版为可选装），也可能是当前账号权限不足；" +
			"请以 root 执行 getstatus 复核——这两种情况的处置完全相反，不能按「没有告警」处理"},
	}
}

// sortCnsecFindings 按分数降序排列，同分按名称稳定排序。
func sortCnsecFindings(fs []cnsecFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].Score != fs[j].Score {
			return fs[i].Score > fs[j].Score
		}
		return fs[i].Name < fs[j].Name
	})
}
