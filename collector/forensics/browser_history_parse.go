package forensics

import (
	"net"
	"net/url"
	"path"
	"strings"
	"time"

	"guardian/collector/shared"
)

// 浏览器历史与下载记录的取值、判定与渲染。
//
// 取证价值分两块，量级完全不同：
//
//   - 下载记录：「这台机器上的这个文件是谁、什么时候、从哪个 URL 下下来的」。
//     文件时间线只能告诉你某个 exe 在什么时候落地，下载记录才给出来源和发起页面——
//     钓鱼邮件里的附件链接、攻击者从自己的 VPS 上拉工具，都在这里留痕。
//   - 历史记录：证明有人在这台机器上主动访问过什么。它的证据强度弱得多——
//     访问一个 URL 不等于做了什么——所以判定收得比下载严，也不给 high。
//
// 不带平台编译标签：这是纯粹的字符串与时间处理，Windows 和 Linux 上的浏览器
// 用的是同一套数据库格式。路径发现那部分才有平台差异，在 browser_history.go。
//
// 隐私边界写在这里，因为它是判定逻辑的一部分而不是附加声明：浏览器历史是个人信息
// 密度最高的取证源之一。本模块只上报命中触发层的条目，正常访问一条都不进报告——
// 不是为了减少噪声（虽然也有这个效果），而是因为把某人几个月的浏览记录导进一份会被
// 转发、归档、附进事故报告的文件里，这件事本身需要理由，而「顺手采了」不是理由。

// browserDownload 一条下载记录。
type browserDownload struct {
	Browser    string    // Chrome / Edge / Firefox …
	Profile    string    // 浏览器配置文件目录名，区分同一浏览器下的多个身份
	OSUser     string    // 该配置文件所属的系统账号
	TargetPath string    // 文件落地的完整路径
	SourceURL  string    // 文件的直接下载地址
	TabURL     string    // 发起下载的页面地址
	Referrer   string    //
	Bytes      int64     // 已接收字节数
	Started    time.Time // 下载开始时刻
	// Danger Chrome 的 danger_type 枚举。Firefox 无对应字段，恒为 0。
	// 它记的是「Chrome 当时怎么判的」，不是我们的判定——见 chromeDangerLabel。
	Danger int
	DBPath string // 记录所在的数据库文件，供人工复核
}

// browserVisit 一条历史访问记录。
type browserVisit struct {
	Browser string
	Profile string
	OSUser  string
	URL     string
	Title   string
	Visits  int64     // 累计访问次数
	Typed   int64     // 其中手工键入地址的次数
	Last    time.Time // 最后一次访问时刻
	DBPath  string
}

// browserOffHours 视为非工作时间的小时区间（含起、不含止），与 USB / 回收站同口径。
const (
	browserOffHoursStart = 0
	browserOffHoursEnd   = 6
)

// browserDocExts 「看起来人畜无害」的文档/图片后缀，用于识别双扩展名伪装。
// 只收这几类是有意的：发票.pdf.exe 是钓鱼，setup.v1.2.exe 不是，
// 前一段必须真的像个文档后缀，判据才成立。
var browserDocExts = map[string]bool{
	".pdf": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true,
	".ppt": true, ".pptx": true, ".txt": true, ".rtf": true, ".csv": true,
	".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".bmp": true,
	".mp3": true, ".mp4": true, ".avi": true, ".htm": true, ".html": true,
}

// browserAnonHosts 匿名分享 / 短链服务。
//
// 共同点是「免登录、不留身份、链接随时失效」，这正是投递载荷需要的性质。
// 刻意不收百度网盘、蓝奏云这类国内常用网盘：正常人每天都在用，收进来就是纯噪声。
//
// 每一项都必须是完整的注册域，且只能用 matchDomain 按域名边界匹配、不能用 matchAny：
// 表里 t.cn、is.gd、file.io 这种极短的域名，纯子串匹配会被任何包含它们的长域名
// 吞掉（moonshot.cn ⊃ t.cn）。所以 ghostbin 这类多后缀的服务要把域名逐个列全，
// 不能写成 "ghostbin." 靠子串去兜。
var browserAnonHosts = []string{
	"pastebin.com", "paste.ee", "hastebin.com", "ghostbin.co", "ghostbin.com",
	"rentry.co", "anonfiles.com", "transfer.sh", "file.io", "gofile.io",
	"bashupload.com", "temp.sh", "0x0.st", "oshi.at", "catbox.moe", "workupload.com",
	"bit.ly", "tinyurl.com", "is.gd", "t.cn", "dwz.cn", "suo.im", "url.cn",
}

// browserShellPaths URL 路径里的 Webshell 特征名。
//
// 这些文件名在正常站点上不会有人去访问——它们是各类 Webshell 的默认落地名和
// 连接工具的默认路径。命中说明这台机器上有人拿浏览器直接连过一个 shell。
var browserShellPaths = []string{
	"/ant.jsp", "/antsword", "/godzilla", "/behinder", "/cmd.jsp", "/cmd.php",
	"/shell.jsp", "/shell.php", "/shell.asp", "/shell.aspx", "/1.jsp", "/1.php",
	"/config.jsp", "/spy.jsp", "/browser.jsp", "/c99.php", "/r57.php",
	"/tunnel.jsp", "/reGeorg", "/neo-reGeorg", "/webshell",
}

// browserCredFilePaths file:// 协议下值得注意的目标：凭据与密钥。
//
// 用浏览器打开这些文件是「已经拿到文件、正在读内容」的动作。正常使用不会发生：
// 没人用浏览器看 SAM 或 id_rsa。
var browserCredFilePaths = []string{
	"/config/sam", "/config/system", "/config/security", "/ntds.dit",
	"/etc/shadow", "/etc/passwd", "/.ssh/id_rsa", "/.ssh/id_dsa", "/.ssh/id_ed25519",
	"/unattend.xml", "/sysprep.inf", "/groups.xml", "/.aws/credentials",
	"/.docker/config.json", "/.kube/config", "/web.config", "/.env",
}

// chromeDangerUserValidated 是 danger_type 里「Chrome 判危险、用户选择了保留」
// 那一档（Chromium 的 DownloadDangerType::USER_VALIDATED）。单独命名是因为它在
// 加权时比其它档多给一级——见 downloadVerdict。
const chromeDangerUserValidated = 6

// chromeDangerLabel 把 Chrome 的 danger_type 翻译成中文，并给出是否值得注意。
//
// 这是「Chrome 当时怎么判的」，不是我们的结论，所以它只能待在加权层：实机上
// 一台正常机器 1032 条下载里 328 条带标记，它无法独立说明任何事。
func chromeDangerLabel(d int) (string, bool) {
	switch d {
	case 0:
		return "", false
	case 1:
		return "浏览器判定为「危险文件类型」", true
	case 2:
		return "浏览器判定为「下载来源 URL 危险」", true
	case 3:
		return "浏览器判定为「文件内容危险」", true
	case 4:
		return "浏览器判定为「文件内容可能危险」", true
	case 5:
		return "浏览器判定为「罕见文件」（无声誉记录）", true
	case chromeDangerUserValidated:
		// 这一条比其它几条都重要：Chrome 拦了，人点了「仍要保留」。
		// 它同时证明了两件事——文件被判危险，且有人主动越过了这个判断。
		return "浏览器曾判定为危险，用户手动选择了保留", true
	case 7:
		return "浏览器判定为「下载来源主机危险」", true
	case 8:
		return "浏览器判定为「可能不需要的软件（PUP）」", true
	default:
		return "浏览器危险标记（danger_type=" + shared.Itoa(d) + "）", true
	}
}

// urlHostOfString 取 URL 的主机名（不含端口），解析失败返回空串。
func urlHostOfString(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// isPublicBareIPHost 判断主机名是不是一个公网裸 IP。
//
// 「裸 IP」和「公网」这两个条件必须同时成立，缺一条都会误报到不能用的程度：
// 内网软件分发服务器就是 http://192.168.x.x/xxx.exe，企业里到处都是；
// 而正常的公网软件下载一律走域名和 CDN，直接对着一个公网 IP 拉 exe 是反常的。
func isPublicBareIPHost(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return !shared.IsPrivateOrLoopback(host)
}

// splitDoubleExtension 识别 xxx.pdf.exe 这类双扩展名伪装。
// 返回伪装用的文档后缀与真实后缀，未命中时两者均为空。
func splitDoubleExtension(name string) (fake, real string) {
	l := strings.ToLower(name)
	real = path.Ext(l)
	if real == "" || !ExecScriptExts[real] {
		return "", ""
	}
	fake = path.Ext(strings.TrimSuffix(l, real))
	if !browserDocExts[fake] {
		return "", ""
	}
	return fake, real
}

// hasRTLOverride 检测文件名里的从右到左覆盖字符（U+202E）。
//
// 这个字符会让资源管理器把 "invoice‮fdp.exe" 显示成 "invoiceexe.pdf"——
// 用户看到的后缀和实际执行的后缀正好相反。它在正常文件名里没有任何用途，
// 出现即为伪装，没有第二种解释。
func hasRTLOverride(s string) bool {
	return strings.ContainsRune(s, '‮') || strings.ContainsRune(s, '‭')
}

// browserPathLower 把落地路径规范成小写、正斜杠形式，供包含匹配用。
func browserPathLower(p string) string {
	return strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
}

// downloadVerdict 给一条下载记录评分。
//
// 基础分是 0，与回收站同一条原则：一台正常机器上有几十上百条下载，把「下载过东西」
// 本身当成风险就是把这个维度变成噪声源。只有下载的东西或它的来路自己说明问题时才上报。
//
// 沿用 4104 那次实机误报换来的两层结构：
//
//   - 触发层：落地位置反常、文件名伪装、命中攻击工具名、来路反常。
//   - 加权层：非工作时段、无发起页面。这些在正常下载里同样常见，
//     单独成立时假阳性率高到不可用，只能给已经成立的判定补分。
func downloadVerdict(d browserDownload) (int, []string) {
	if d.TargetPath == "" && d.SourceURL == "" {
		return 0, nil
	}
	lpath := browserPathLower(d.TargetPath)
	base := path.Base(lpath)
	ext := path.Ext(base)
	rawBase := path.Base(strings.ReplaceAll(d.TargetPath, `\`, "/"))
	srcHost := urlHostOfString(d.SourceURL)
	if srcHost == "" {
		srcHost = urlHostOfString(d.TabURL)
	}

	var sig int
	var reasons []string
	add := func(pts int, msg string) {
		sig += pts
		reasons = append(reasons, msg)
	}

	// 工具名命中分两档，这是实机验证纠正的：一台干净机器上，安全设备导出的告警报告
	// 叫「CobaltStrike 远控木马活动事件_天堤威胁情报告警日志_20260805110756.zip」——
	// 名字里确实有工具名，内容却是一份告警日志。可执行体叫这个名字基本就是那个东西，
	// 压缩包和文档叫这个名字往往只是「名称提及」，两者不该并列在同一栏。
	if tool := MatchAttackTool(base); tool != "" {
		if ext == "" || execDirectExts[ext] {
			add(75, "下载的文件名命中已知攻击工具「"+tool+"」（T1105 工具传输）")
		} else {
			add(40, "下载的文件名里出现已知攻击工具名「"+tool+"」（"+ext+
				" 文件，可能只是名称提及，需人工确认内容）")
		}
	}
	if hasRTLOverride(rawBase) {
		add(75, "文件名内嵌从右到左覆盖字符（U+202E），资源管理器里显示的后缀与真实后缀相反——纯伪装手法，无正常用途（T1036.002）")
	}
	if fake, real := splitDoubleExtension(rawBase); fake != "" {
		add(70, "双扩展名伪装："+fake+real+"，看着像"+fake+"文档，实际是"+real+"（T1036.007）")
	}

	// 落地位置反常。浏览器默认下载目录是用户的 Downloads，落到下面这几个地方
	// 都要用户主动改保存路径，而改到这些位置没有正常理由。
	switch {
	case isWebPath(lpath) && ExecScriptExts[ext]:
		add(70, "文件直接下载进 Web 站点目录（"+ext+"）——Webshell 上传的一条常见路径（T1505.003）")
	case browserAutostartPath(lpath):
		add(70, "文件下载进开机自启目录，重启后会自动执行（T1547.001）")
	case strings.Contains(lpath, "/windows/system32/") || strings.Contains(lpath, "/windows/syswow64/"):
		add(60, "文件下载进系统目录 System32/SysWOW64，需管理员权限，正常下载不会落在这里")
	}

	// 来路反常。可执行体与压缩包分两档，是实机验证纠正的第二处：原先两类合判，
	// 结果一台正常机器上「从公网裸 IP 下载压缩包」大量为真——安全设备导出报告、
	// OA 导出附件走的都是 IP 直连。可执行体那一档在同一批数据上没有正常样本，
	// 保持 high；压缩包降到 medium，它仍是投递载荷的主要形态，不能不报，
	// 但也不该和「下了个 mimikatz.exe」摆在一起。
	//
	// 网页脚本（.js/.php/.jsp）不在这条判据里：从 CDN 保存一个 js 是日常操作，
	// 实机上第一版就把 app.1754545567852.js 报成了 high——见 execDirectExts。
	switch {
	case isPublicBareIPHost(srcHost) && execDirectExts[ext]:
		add(60, "可执行文件直接下载自公网裸 IP（"+srcHost+"）——正常软件分发走域名与 CDN（T1105）")
	case isPublicBareIPHost(srcHost) && isArchiveExt(ext):
		add(40, "压缩包直接下载自公网裸 IP（"+srcHost+"），需确认解压后的内容（T1105）")
	default:
		if execDirectExts[ext] || isArchiveExt(ext) {
			if hit, ok := shared.MatchDomain(srcHost, browserAnonHosts); ok {
				add(50, "可执行/压缩文件下载自匿名分享或短链服务（"+hit+"）——这类服务免登录、链接随时失效，常被用于投递载荷")
			}
		}
	}

	if sig == 0 {
		return 0, nil // 触发层没命中就不上报：下载本身不是证据
	}

	score := sig
	// Chrome 自己的危险标记。它原先在触发层拿 35 分，被实机数据推翻并降到加权层：
	// 一台正常机器上 1032 条下载里有 328 条带着 danger_type，全是误报——Chrome 对
	// 小众国产软件、自编译工具、无签名安装包一律标记，标记率超过三成。一个在正常
	// 样本上大面积为真的信号不携带区分恶意的信息，让它独立触发，等于把「凡是下载过
	// 无签名 exe 的机器」整片报出来，真正的证据反而被这 328 条挤出上报上限。
	//
	// 留在加权层是因为它仍有价值：当别的判据已经成立时，「浏览器当时也觉得不对」
	// 确实让事情更可疑一层。danger_type=6（Chrome 拦了、人点了「仍要保留」）单独
	// 加一档——它多证明了一件事：有人主动越过了这个警告。
	if label, notable := chromeDangerLabel(d.Danger); notable {
		pts := 10
		if d.Danger == chromeDangerUserValidated {
			pts = 20
		}
		score += pts
		reasons = append(reasons, label+"（浏览器当时的判定，非本工具结论，需人工复核）")
	}
	if !d.Started.IsZero() {
		if h := d.Started.Local().Hour(); h >= browserOffHoursStart && h < browserOffHoursEnd {
			score += 15
			reasons = append(reasons, "下载时间在 "+shared.FmtLocalTime(d.Started)+"（非工作时段），需核对当时是否有人在场")
		}
	}
	// 没有发起页面：不是从某个网页上点出来的，而是直接把地址贴进地址栏或由脚本发起。
	// 只作加权——浏览器重启、从收藏夹点击、跨站跳转都会让这两个字段空掉。
	if d.TabURL == "" && d.Referrer == "" {
		score += 10
		reasons = append(reasons, "无发起页面与来源页（tab_url / referrer 均为空），不是从网页点击产生的下载")
	}

	// 「压缩包里出现工具名」这一档压在 high 线以下。它只有 40 分，靠加权层三条
	// 全中（非工作时段 + 无发起页 + Chrome 标记）能凑到 70，但支撑它的事实始终
	// 只是「文件名里有那个词」——实机上那是一份叫「CobaltStrike…告警日志.zip」
	// 的安全设备导出报告。这种结论要人打开看一眼才能定，不该占 high 的注意力配额；
	// 真正的可执行体走的是 75 分那一档，不受这里影响。
	if sig <= 40 && score >= shared.RiskHighMin {
		score = shared.RiskHighMin - 1
	}
	if score > 100 {
		score = 100
	}
	return score, reasons
}

// browserAutostartPath 判断落地路径是否在开机自启目录（双平台）。
func browserAutostartPath(lpath string) bool {
	for _, p := range []string{
		"/start menu/programs/startup", // Windows 启动目录（英文）
		"/「启动」", "/启动/",                // 中文版 Windows 上同一目录的显示名
		"/.config/autostart", // Linux XDG 自启
		"/etc/xdg/autostart",
	} {
		if strings.Contains(lpath, p) {
			return true
		}
	}
	return false
}

// visitVerdict 给一条历史访问记录评分。
//
// 判定比下载严得多，理由是证据强度：下载记录对应一个落在磁盘上的文件，访问记录
// 只说明有人打开过一个地址。所以这里的触发层只收「访问它本身就说明问题」的形态，
// 并且不给 high——把「访问过某个 URL」和「Webshell 落地」摆在同一栏里，
// 会稀释后者，而这个工具的价值就在于让人先看到后者。
func visitVerdict(v browserVisit) (int, []string) {
	raw := v.URL
	if raw == "" {
		return 0, nil
	}
	lower := strings.ToLower(raw)
	u, _ := url.Parse(raw)
	host := ""
	port := ""
	lpath := lower
	if u != nil {
		host = strings.ToLower(u.Hostname())
		port = u.Port()
		lpath = strings.ToLower(u.Path)
	}

	var sig int
	var reasons []string
	add := func(pts int, msg string) {
		sig += pts
		reasons = append(reasons, msg)
	}

	if hit, ok := shared.MatchAny(lpath, browserShellPaths); ok {
		add(65, "访问的 URL 路径命中 Webshell 特征「"+hit+"」——有人用浏览器直接连过一个 shell（T1505.003）")
	} else if tool := MatchAttackTool(path.Base(lpath)); tool != "" {
		add(60, "访问的 URL 指向已知攻击工具「"+tool+"」（T1105 工具传输）")
	}

	if strings.HasPrefix(lower, "file://") {
		if hit, ok := shared.MatchAny(lpath, browserCredFilePaths); ok {
			add(55, "用浏览器打开本地凭据/密钥文件（"+hit+"）——正常使用不会发生，是「已拿到文件、正在读内容」的动作（T1552.001）")
		}
	}

	// 内网 IP + 中间件管理后台。运维日常也会这么做，所以分数只给到 medium 档：
	// 它要回答的是「事发时段有没有人在内网踩点」，那个判断必须由人结合时间线来下。
	if ip := net.ParseIP(host); ip != nil && shared.IsPrivateOrLoopback(host) && !ip.IsLoopback() {
		if hit, ok := shared.MatchAny(lpath, shared.SensitivePaths); ok {
			add(40, "访问内网主机 "+host+" 的管理/敏感路径（"+hit+"）——内网横向踩点的痕迹，需结合时间线核对是否为运维日常操作")
		}
	}

	if sig == 0 {
		return 0, nil
	}

	score := sig
	// 公网裸 IP 的非标准端口。这一条原先在触发层，被实机数据推翻并降到加权层：
	// 一台正常开发机上它命中了近两百条，全部是误报——泛微 OA、Langflow、
	// 自建服务、本项目自己的 Web 端，用 IP:端口 直接访问一个 Web 服务是开发运维
	// 的日常，不是 C2 的特征。一个在正常样本上大面积为真的信号不携带区分恶意的
	// 信息，让它独立触发，等于把这个维度变成噪声发生器。
	//
	// 也没有把它删掉：当别的判据已经成立时，「目标是个裸 IP 的非标端口」确实
	// 让事情更可疑一层。判断外联本身是网络连接与网络现场快照两个维度的事，
	// 那里有进程上下文，浏览器历史里没有。
	if ip := net.ParseIP(host); ip != nil && isPublicBareIPHost(host) &&
		port != "" && port != "80" && port != "443" {
		score += 10
		reasons = append(reasons, "目标是公网裸 IP 的非标准端口（"+host+":"+port+"）")
	}
	// 手工键入的地址。这是历史记录里信号最好的一个字段：点链接进去可能是被诱导的，
	// 手打或粘贴地址栏说明访问者知道自己要去哪。
	if v.Typed > 0 {
		score += 12
		reasons = append(reasons, "该地址被手工键入或粘贴到地址栏 "+shared.Itoa(int(v.Typed))+" 次（不是点击链接进入），访问者明确知道目标")
	}
	if !v.Last.IsZero() {
		if h := v.Last.Local().Hour(); h >= browserOffHoursStart && h < browserOffHoursEnd {
			score += 10
			reasons = append(reasons, "最后一次访问在 "+shared.FmtLocalTime(v.Last)+"（非工作时段）")
		}
	}

	// 历史访问一律压在 high 线以下。访问一个 URL 不等于做了什么，
	// 而 high 这一栏是留给 Webshell 落地、影子账号这类直接证据的。
	if score >= shared.RiskHighMin {
		score = shared.RiskHighMin - 1
	}
	return score, reasons
}

// downloadDetail 一行内说清「谁、什么时候、从哪、下了什么、多大」。
func downloadDetail(d browserDownload) string {
	var b strings.Builder
	b.WriteString(d.TargetPath)
	if d.Bytes > 0 {
		b.WriteString(" 大小=" + recycleSize(d.Bytes))
	}
	if d.SourceURL != "" {
		b.WriteString(" 来源=" + truncURL(d.SourceURL))
	}
	if d.TabURL != "" && d.TabURL != d.SourceURL {
		b.WriteString(" 发起页=" + truncURL(d.TabURL))
	}
	b.WriteString(" 浏览器=" + browserLabel(d.Browser, d.Profile, d.OSUser))
	if d.DBPath != "" {
		b.WriteString(" 记录=" + d.DBPath)
	}
	return b.String()
}

// visitDetail 同上，用于历史访问记录。
func visitDetail(v browserVisit) string {
	var b strings.Builder
	b.WriteString(truncURL(v.URL))
	if t := strings.TrimSpace(v.Title); t != "" {
		b.WriteString(" 标题=" + TruncText(t, 60))
	}
	b.WriteString(" 访问 " + shared.Itoa(int(v.Visits)) + " 次")
	b.WriteString(" 浏览器=" + browserLabel(v.Browser, v.Profile, v.OSUser))
	if v.DBPath != "" {
		b.WriteString(" 记录=" + v.DBPath)
	}
	return b.String()
}

// browserLabel 把「浏览器 + 配置文件 + 系统账号」拼成一个可读标识。
//
// 系统账号必须带上：一台机器上多个用户各有各的浏览器数据，而「哪个账号干的」
// 是这条证据里最关键的部分——报告里少了它，时间线就对不上人。
func browserLabel(browser, profile, osUser string) string {
	s := browser
	if profile != "" && !strings.EqualFold(profile, "Default") {
		s += "/" + profile
	}
	if osUser != "" {
		s += "（账号 " + osUser + "）"
	}
	return s
}

// truncURL 截断过长的 URL。带 token 的地址能有几千字符，原样塞进摘要会把整行冲垮。
func truncURL(u string) string { return TruncText(u, 160) }

// truncText 按字符（不是字节）截断，避免把多字节字符切成乱码。
func TruncText(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// chromeTimeToTime Chrome / Edge 的时间戳：1601-01-01 UTC 起的微秒数。
//
// 与 Windows FILETIME 只差一个 100 纳秒 vs 微秒的量级，所以直接复用
// filetimeUint64ToTime。上界校验不是形式主义：这些值来自攻击者可写的文件，
// 而一个 3021 年的时间戳进了报告，整条时间线的可信度就都没了。
func chromeTimeToTime(us int64) (time.Time, bool) {
	if us <= 0 || us > 1<<62 {
		return time.Time{}, false
	}
	t, ok := shared.FiletimeUint64ToTime(uint64(us) * 10)
	if !ok || !plausibleRecordTime(t) {
		return time.Time{}, false
	}
	return t, true
}

// firefoxTimeToTime Firefox 的 PRTime：Unix 纪元起的微秒数。
func firefoxTimeToTime(us int64) (time.Time, bool) {
	if us <= 0 || us > 1<<62 {
		return time.Time{}, false
	}
	t := time.Unix(us/1e6, (us%1e6)*1000).UTC()
	if !plausibleRecordTime(t) {
		return time.Time{}, false
	}
	return t, true
}

// plausibleRecordTime 时间戳是否落在「可能是真实浏览记录」的区间内。
//
// 下界取 1995 年（万维网普及之前不会有浏览记录），上界取当前时间往后一天
// （容忍机器时钟略快，但不容忍未来时间戳）。越界的一律当作「没有时间」处理，
// 而不是照样写进报告——一条 1601 年或 2185 年的记录会让读报告的人怀疑整份数据。
func plausibleRecordTime(t time.Time) bool {
	if t.Year() < 1995 {
		return false
	}
	return t.Before(time.Now().Add(24 * time.Hour))
}
