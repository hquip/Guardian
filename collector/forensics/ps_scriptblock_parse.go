package forensics

import (
	"regexp"
	"sort"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

// PowerShell 4104 脚本块内容的判定逻辑。不带平台标签，便于用真实脚本样本验证。
//
// 与既有能力的分工必须守住：
//   - hardening_windows.go 检查 ScriptBlockLogging 有没有开（是运维债）；
//   - wlDetectProcCmdline 用 wlCmdSigs 查 4688 的命令行（一行命令）；
//   - 本模块查 4104 的脚本正文本体（可以几千行），补的是「命令行里看不见」的那部分。
//
// 为什么必须看正文：攻击者的入口命令往往干净得像正常运维操作
//（powershell -File update.ps1），恶意逻辑全在脚本体内。只查命令行等于只看信封不看信。
//
// 一个常被忽略的取证要点：即使 ScriptBlockLogging 没有开启，Windows 仍会把它自己
// 判定为可疑的脚本块以 Warning 级别记进 4104。所以这个通道在「日志没开」的机器上
// 依然可能有内容，而且那些内容恰恰是系统自己都觉得不对的——见 psWarningLevelBonus。

// 采集参数与 EventData 字段名。放在这个不带平台标签的文件里，是为了让 PowerShell
// 查询串（winlog_windows.go）和判定侧引用同一份定义——字段名写错的后果是静默拿到空串，
// 判定会一路正常跑完并得出「这台机器没有可疑脚本」，是最难发现的一类错。
const (
	psOperationalChannel = "Microsoft-Windows-PowerShell/Operational"
	psChannelLabel       = "PowerShell/Operational" // 报告里的显示名，全称太长会挤掉表格其它列
	psEventScriptBlock   = 4104

	psFieldScriptText = "ScriptBlockText"
	psFieldPath       = "Path"
	psFieldBlockID    = "ScriptBlockId"
	psFieldMsgNum     = "MessageNumber"
	psFieldMsgTotal   = "MessageTotal"
	// 下面两个不是 Windows 的字段，是采集侧塞进同一个 map 的附加信息。
	// 下划线前缀避免与真实 EventData 字段撞名。
	psFieldTextLen = "_len"
	psFieldLevel   = "_level"

	psLevelWarning = 3 // Windows 自身判定可疑时的级别
	psLevelVerbose = 5 // 开启 ScriptBlockLogging 后的常规记录级别

	psMaxWarningEvents = 200
	psMaxVerboseEvents = 300
	// psScriptTextLimit 单条事件回传的正文上限（字符）。4104 的正文可达几十 KB，
	// 不截断则一次扫描的 JSON 能到几十 MB。
	psScriptTextLimit = 4000
	// psScriptMergedLimit 分片合并后的总长上限，防止一个超大脚本吃掉整份报告。
	psScriptMergedLimit = 12000
	// psMaxItems 本维度上报条数上限，与其它检测保持同一量级。
	psMaxItems = 40
)

// psScriptBlock 一条（或一组分片合并后的）4104 记录，已剥离 Windows 事件结构。
//
// 特意不直接吃 rawWinEvent：那个类型带 windows 编译标签，判定逻辑一旦依赖它就只能
// 上真机肉眼核对。这里的字段都是纯数据，可以用真实脚本样本在任何开发机上验证。
type psScriptBlock struct {
	Time     string
	Script   string // 正文，可能已被 psScriptTextLimit 截断
	Path     string // 脚本文件路径；为空表示无文件执行
	BlockID  string
	MsgNum   int
	MsgTotal int
	TrueLen  int  // 截断前的真实字符数，0 表示采集侧未提供
	Warning  bool // 该记录是否由 Windows 以 Warning 级别写入
}

// psSuspectSig 脚本块专用签名。
// 只收 wlCmdSigs 没覆盖或覆盖不够细的手法，不重复造表：Mimikatz、编码命令、
// 远程下载这些 wlCmdSigs 已经有了，调用方会把两张表都跑一遍。
type psSuspectSig struct {
	re    *regexp.Regexp
	score int
	label string
	mitre string
}

var psScriptSigs = []psSuspectSig{
	// 内存加载 .NET 程序集：无文件攻击的核心手法。载荷不落盘，
	// 磁盘扫描与文件哈希比对全部失效，脚本块日志往往是唯一留痕的地方。
	{regexp.MustCompile(`(?i)(\[(System\.)?Reflection\.Assembly\]|Assembly)\s*\]?\s*::\s*(Load|UnsafeLoad)`),
		75, "内存加载 .NET 程序集(无文件执行)", "T1620"},
	// shellcode 注入三件套。出现在 PowerShell 脚本里几乎没有正当理由。
	{regexp.MustCompile(`(?i)VirtualAlloc(Ex)?|WriteProcessMemory|CreateRemoteThread|NtCreateThreadEx|RtlMoveMemory`),
		80, "shellcode 注入 API 调用", "T1055"},
	{regexp.MustCompile(`(?i)Add-Type\s+.*-(TypeDefinition|MemberDefinition)|DllImport\s*\(`),
		50, "动态编译 P/Invoke 声明(调用 Win32 API)", "T1055"},
	// AMSI：比 wlCmdSigs 的 amsiInitFailed 覆盖更全（含直接补丁 AmsiScanBuffer 的写法）。
	{regexp.MustCompile(`(?i)amsiInitFailed|AmsiUtils|AmsiScanBuffer|amsi\.dll`),
		70, "AMSI 反恶意软件接口绕过", "T1562.001"},
	{regexp.MustCompile(`(?i)EtwEventWrite|EtwpEventWrite|ntdll.*Etw`),
		65, "ETW 遥测绕过(致盲 EDR)", "T1562.006"},
	// 凭据窃取。DPAPI 解密尤其值得关注：它能解开浏览器保存的口令与 Windows 凭据库。
	{regexp.MustCompile(`(?i)CryptUnprotectData|ProtectedData\]::Unprotect|LsaEnumerateLogonSessions`),
		65, "DPAPI/LSA 凭据解密", "T1555"},
	{regexp.MustCompile(`(?i)ConvertTo-SecureString\s+.*-AsPlainText\s+-Force`),
		35, "脚本内嵌明文口令转换", "T1552.001"},
	{regexp.MustCompile(`(?i)Get-WmiObject.*Win32_ShadowCopy|Copy-VSS|vssadmin.*create\s+shadow`),
		55, "卷影副本操作(常用于抓取 NTDS/SAM)", "T1003.002"},
	// 域侦察：PowerView / AD 模块的典型调用。
	{regexp.MustCompile(`(?i)Get-Net(User|Group|Computer|Domain|Session|Share)|Invoke-ShareFinder|Find-DomainShare|Get-ADUser\s+-Filter\s+\*`),
		55, "域内侦察(PowerView 类)", "T1087.002"},
	// 持久化：计划任务 / WMI 订阅 / 注册表自启。
	{psPersistenceSig,
		60, "脚本内建立持久化(计划任务/WMI 订阅)", "T1053.005/T1546.003"},
	// 反射式 DLL 注入与常见攻击框架函数名。
	{regexp.MustCompile(`(?i)Invoke-(ReflectivePEInjection|Shellcode|DllInjection|Mimikatz|PSInject|TokenManipulation)`),
		85, "攻击框架函数调用(PowerSploit 类)", "T1059.001"},
	// 下载后直接执行：接的是 wlCmdSigs 里被标为 cmdOnly 的那条「远程下载/执行」。
	// 区别在于这里要求下载与 Invoke-Expression 同时出现——那才是载荷不落盘的形态；
	// 一个孤立的 Invoke-WebRequest 在运维脚本里是日常操作，不该单独触发。
	{regexp.MustCompile(`(?i)(\bIEX\b|Invoke-Expression)[\s\S]{0,150}(DownloadString|DownloadFile|Invoke-WebRequest|Net\.WebClient)|(DownloadString|DownloadFile|Invoke-WebRequest)[\s\S]{0,150}(\bIEX\b|Invoke-Expression)`),
		75, "远程下载后直接执行(载荷不落盘)", "T1105"},
	// 无限循环回连：脚本形态的 C2 信道。
	{regexp.MustCompile(`(?i)while\s*\(\s*\$?true\s*\)[\s\S]{0,200}(Invoke-WebRequest|WebClient|Net\.Sockets|TcpClient)`),
		70, "循环回连(脚本形态 C2 信道)", "T1071.001"},
	{regexp.MustCompile(`(?i)New-Object\s+.*Net\.Sockets\.TCPClient|System\.Net\.Sockets\.TcpListener`),
		65, "原始 TCP 套接字(反弹 shell)", "T1059.001"},
}

// psObfuscationScore 按统计特征判断脚本是否被混淆。
//
// 这是本模块比关键词表更耐久的一半：签名表永远追不上新的混淆工具，但混淆本身要付的
// 代价是稳定的——为了躲开字符串匹配，攻击者必须把标识符拆碎重组。
//
// 第三个返回值是命中的独立特征数，调用方据此决定这些特征能不能「独立成立」。
// 这个区分是实机验证换来的：只看总分时，本工具自己调用 Get-NetTCPConnection 触发的
// Windows CDXML 模块加载，会在一台干净机器上产出 18 条 high 级误报。任何单一统计特征
// 都有正当用途，凑到一起才说明问题——所以分数和特征数必须分开返回。
func psObfuscationScore(script string) (int, []string, int) {
	n := len(script)
	if n < 40 {
		return 0, nil, 0 // 太短的片段统计特征没有意义
	}
	var score, feats int
	var hits []string
	hit := func(pts int, msg string) {
		score += pts
		feats++
		hits = append(hits, msg)
	}

	// 反引号转义（`i`e`x），最省事的绕过字符串匹配的手法。
	if bt := psObfTicks(script); bt >= 5 && bt*100/n >= 1 {
		hit(45, "反引号转义混淆（"+shared.Itoa(bt)+" 处，用于打断关键词匹配）")
	}
	// [char] 字符码拼装：把 'IEX' 写成 [char]73+[char]69+[char]88。
	if c := countFold(script, "[char]"); c >= 4 {
		hit(45, "字符码拼装（[char] × "+shared.Itoa(c)+"）")
	}
	// -join 数组重组。门槛定得比其它判据高：-join 在正常脚本里是常用操作
	//（把数组拼成一行日志、拼命令参数），出现三五次说明不了任何问题。
	if c := countFold(script, "-join"); c >= 6 || countFold(script, "]::join") >= 3 {
		hit(30, "数组重组拼接（-join × "+shared.Itoa(c)+"）")
	}
	if psFormatObfuscation(script) {
		hit(35, "格式化字符串逆序重排（'{1}{0}' -f ...，典型的标识符打散手法）")
	}
	// 长 base64 串。放在混淆而不是签名里，因为它没有固定关键词可匹配。
	if m := psB64Re.FindString(script); m != "" {
		hit(40, "内嵌长 base64 载荷（"+shared.Itoa(len(m))+" 字符）")
	}
	// 字符串反转后执行：'noisserpxE-ekovnI' 这类。
	if psReverseRe.MatchString(script) {
		hit(40, "字符串反转还原后执行")
	}
	// 这里刻意没有「${} 变量名花括号包裹」这条判据。它曾经存在（阈值 8 个、25 分），
	// 被实机数据否掉：${var} 是 PowerShell 的必需语法而不是混淆痕迹——变量名含特殊
	// 字符时必须这么写——而 CDXML 自动生成的模块代码（Get-NetTCPConnection 等）
	// 里有几十个 ${RemotePortEnd} 这样的参数。它在正常代码里比在混淆代码里更常见，
	// 调阈值也救不回来，因为两者的分布是完全重叠的。不要再把它加回来。
	if score > 100 {
		score = 100 // 混淆本身只是手法，不该单凭它顶满总分
	}
	return score, hits, feats
}

// psFormatObfuscation 检测 '{1}{0}' -f 'EX','I' 这类把标识符打散重排的写法。
//
// 判据是占位符的顺序，不是占位符的数量。{0}{1} 是正常的格式化输出，比如
// "{0} 耗时 {1}ms" -f $name,$ms；而混淆必须把顺序打乱才能藏住原本的字符串，
// '{1}{0}' -f 'EX','I' 还原出来才是 IEX。不看顺序的话，任何一行带两个占位符的
// 日志格式化都会被报成混淆，而那是每个运维脚本都有的东西。
func psFormatObfuscation(s string) bool {
	for _, m := range psFormatSeqRe.FindAllStringSubmatch(s, -1) {
		seq := m[1]
		var prev byte
		for i := 0; i+2 < len(seq); i += 3 { // 每个占位符固定三字节 {d}
			d := seq[i+1]
			if i > 0 && d < prev {
				return true // 出现逆序，正常格式化不会这样写
			}
			prev = d
		}
	}
	return false
}

// psObfTicks 只统计「用于混淆的」反引号，不是反引号总数。
//
// 这个区分是这条判据能不能用的前提。PowerShell 里反引号有三种用法，长得一样但含义完全不同：
//
//	Copy-Item -Path a `      ← 行尾续行，运维脚本里每行一个，完全合法
//	    -Destination b
//	"line1`nline2"            ← 标准转义序列（`n `t `r 与 `" `$ `' 等），字符串里极常见
//	I`E`X (N`ew-Ob`ject ...)  ← 转义一个本来不需要转义的字符，纯为打断关键词匹配
//
// 只数总数会把前两种报成第三种：一个 100 行、每行都用续行的部署脚本能轻松凑出
// 100 个反引号，密度也超过任何合理阈值——调阈值治不了，因为两者的密度区间是重叠的。
// 真正的判据是反引号后面跟着什么，而不是有多少个。
func psObfTicks(s string) int {
	n := 0
	for i := 0; i+1 < len(s); i++ {
		if s[i] != '`' {
			continue
		}
		if !strings.ContainsRune(psTickBenignNext, rune(s[i+1])) {
			n++
		}
		i++ // 跳过被转义的那个字符，避免 `` 被算成两次
	}
	return n
}

// psTickBenignNext 反引号后面出现这些字符时属于合法用法，不计入混淆。
//
// 只收最常见的几个而不是 PowerShell 全部转义序列（`0 `a `b `e `f `v 也是合法的）：
// 那几个在真实脚本里极少出现，而混淆工具打散 IEX / Invoke / New-Object 时恰好会用到
// 其中的字母。为了排除几乎不会发生的误报而放过一整类混淆写法，不是好交易。
//
// 大小写敏感是有意的：PowerShell 的转义序列只认小写，`n 是换行而 `N 不是，
// 所以任何大写字母跟在反引号后面都只可能是混淆。
const psTickBenignNext = "ntr\"'$` \t\r\n"

var (
	// psFormatSeqRe 抓出 -f 前面连续的占位符串（至少两个），交给 psFormatObfuscation
	// 判断序号是否逆序。正则本身不判断顺序——那是它表达不了的东西。
	psFormatSeqRe = regexp.MustCompile(`((?:\{\d\}){2,})[^'"]*['"]?\s*-f\s`)
	// psB64Re 连续 100 字符以上的 base64。取 100 是为了避开正常脚本里的
	// 证书指纹、GUID 拼接和哈希值——那些长度都远小于一段可执行载荷。
	psB64Re = regexp.MustCompile(`[A-Za-z0-9+/]{100,}={0,2}`)
	// psReverseRe 反转执行：常见写法是把字符数组反转再 -join。
	psReverseRe = regexp.MustCompile(`(?i)(\[array\]::reverse|ToCharArray\(\)[\s\S]{0,40}Reverse)`)
)

var (
	psPersistenceSig    = regexp.MustCompile(`(?i)Register-(Scheduled|WmiEvent)|New-ScheduledTask|__EventFilter|CommandLineEventConsumer`)
	psWMIPersistenceSig = regexp.MustCompile(`(?i)Register-WmiEvent|__EventFilter|CommandLineEventConsumer`)
	psTaskInvocation    = regexp.MustCompile(`(?im)(?:^|[;|={}])[ \t]*(?:&[ \t]+)?(?:ScheduledTasks\\)?(?:Register|New)-ScheduledTask[\w-]*[ \t]+[-$@]`)
)

// psScriptBlockVerdict 综合判定一个脚本块。
//
// 判定分两层，这个结构本身就是结论：
//
//   - 触发层：只有「实质性签名命中」或「≥2 个独立混淆特征同时成立」才允许上报。
//   - 加权层：上下文信号（Warning 级别、无文件执行）只调整已经成立的判定的分数，
//     永远不能让一段本来干净的脚本变成上报项。
//
// 这两层的分离是实机验证换来的，代价是 18 条 high 级误报。原先的实现只有一个总分：
// 任何信号都往上加，凑过 60 就是 high。结果本工具自己调用 Get-NetTCPConnection 时，
// Windows 加载的 CDXML 模块代码靠「${} 密度」这一个混淆特征加上 Warning、Path 为空
// 两个上下文项，在一台没有任何攻击的机器上稳定凑出 high——而且是我们自己造的证据。
//
// fromFile 为 false 表示 4104 的 Path 字段为空。这在恶意场景里意味着无文件执行，
// 即 IEX、-EncodedCommand 或交互式输入，磁盘上没有任何可扫描或比对哈希的东西；
// 但在正常场景里它同样是多数——模块内联代码、Import-Module 加载的 CDXML、
// 交互式命令的 Path 都是空的。所以它只配当加权项。
//
// warningLevel 为 true 表示这条 4104 由 Windows 以 Warning 级别写入。它不代表
// 「Windows 认为这是恶意的」：该通道未开启 ScriptBlockLogging 时的默认留痕级别就是
// Warning，而系统内置的可疑判定宽泛到会把整批自动生成的模块代码算进去。同样只配加权。
func psScriptBlockVerdict(script string, fromFile, warningLevel bool) (int, []string) {
	low := strings.ToLower(script)
	taskWrapper := strings.Contains(strings.ReplaceAll(low, "\\", "/"), "root/microsoft/windows/taskscheduler") &&
		strings.Contains(low, "__cmdletization_")
	var sigScore int
	var reasons []string
	for _, s := range psScriptSigs {
		match := s.re.MatchString(script)
		if match && taskWrapper && s.re == psPersistenceSig {
			match = psWMIPersistenceSig.MatchString(script) || psTaskInvocation.MatchString(script)
		}
		if match {
			sigScore += s.score
			reasons = append(reasons, s.label+"（"+s.mitre+"）")
		}
	}

	obf, obfHits, obfFeats := psObfuscationScore(script)

	// 没有任何实质性签名时，单个混淆特征不足以上报：每一条混淆判据在正常代码里
	// 都能找到反例（续行反引号、正常的 -f 格式化、长指纹串），而「反引号打散 +
	// 字符码拼装 + 格式化逆序」同时出现在一段正常脚本里几乎不可能。
	if sigScore == 0 && obfFeats < 2 {
		return 0, nil
	}
	score := sigScore + obf
	reasons = append(reasons, obfHits...)

	if warningLevel {
		score += psWarningLevelBonus
		reasons = append(reasons, "该记录由 Windows 以 Warning 级别写入（该通道未开启 ScriptBlockLogging 时的"+
			"默认留痕级别，正常模块代码也会是 Warning，仅作弱参考）")
	}
	if !fromFile {
		score += psNoFileBonus
		reasons = append(reasons, "脚本不来自文件（Path 为空），在内存中直接执行——"+
			"磁盘上无对应文件可扫描或比对哈希（T1059.001 无文件执行）")
	}
	// 纯混淆、无签名命中时压在 high 线以下：能确认的只是「这段代码被刻意打散了」，
	// 具体要干什么并没有识别出来，这种结论需要人来看，不该占用 high 的注意力配额。
	if sigScore == 0 && score >= shared.RiskHighMin {
		score = shared.RiskHighMin - 1
	}
	if score > 100 {
		score = 100
	}
	return score, reasons
}

const (
	// psWarningLevelBonus Windows 以 Warning 级别留痕时的加分。压得比原先（15）低，
	// 因为实机数据显示正常机器上的 4104 Warning 记录几乎全是模块加载。
	psWarningLevelBonus = 8
	// psNoFileBonus 无文件执行的加分。同样压低（原先 20）：正常系统上 Path 为空
	// 才是常态，它只在已经命中签名时才补充「而且还没落地文件」这一层信息。
	psNoFileBonus = 12
)

// psScriptSummary 脚本正文的摘要，用于报告里的辨识。
//
// 与 cred_parse.go 同一条红线：这份报告会被导出成 HTML、装进证据包、发给甲方、
// 存进工单系统。把脚本里的口令或密钥打印进去，等于用一份安全报告完成了二次泄露。
//
// 两道防护，缺一不可：
//  1. 只取开头，不按命中位置截取上下文——按位置截取等于专门去口令附近取样；
//  2. 先遮蔽凭据赋值。第 1 条单独不够：脚本开头恰恰常是配置区，
//     $password='...' 就在前几行，这一点由 TestPSScriptSummaryNeverLeaksSecrets 钉着。
//
// 要看全文的人应该去查事件日志原文，而不是从报告里读。
func psScriptSummary(script string, max int) string {
	s := psRedactSecrets(script)
	s = strings.Join(strings.Fields(s), " ") // 折叠换行与连续空白，让一行能看出结构
	if len(s) <= max {
		return s
	}
	// 按字节切会把多字节字符切成乱码（脚本里的中文注释很常见），按 rune 切。
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// psRedactSecrets 遮蔽脚本里看起来像凭据的字面量。
//
// 只作用于展示路径，判定始终看原文——遮蔽后的文本会让签名匹配失效。
// 宁可多遮：一个被误遮的普通字符串只是少了点辨识信息，而一个漏遮的口令是一次泄露事故。
func psRedactSecrets(s string) string {
	for _, re := range psSecretRes {
		s = re.ReplaceAllString(s, "${1}<已遮蔽>")
	}
	return s
}

// psSecretRes 每条都必须把「要保留的前缀」放进第 1 个捕获组，其余部分整体替换掉。
var psSecretRes = []*regexp.Regexp{
	// $password = '...' / $apiKey = "..." / $token = '...'
	regexp.MustCompile(`(?i)(\$[\w:]*(?:pass|pwd|secret|key|token|cred|api)[\w:]*\s*=\s*)['"][^'"\r\n]*['"]`),
	// -Password 'xxx' / -AsPlainText 'xxx' / -Token "xxx"
	regexp.MustCompile(`(?i)(-(?:password|asplaintext|token|secret|apikey|credential)\s+)['"][^'"\r\n]*['"]`),
	// 连接串与 URL 里的键值：Password=xxx; pwd=xxx&
	regexp.MustCompile(`(?i)((?:password|pwd|secret|token|apikey)\s*=\s*)[^;'"&\s\r\n]+`),
	// 哈希表字面量：Password = 'xxx'（Set-WmiInstance/New-Object 的 -Property 常用这种写法）
	regexp.MustCompile(`(?i)((?:password|pwd|secret|token|apikey)\s*=\s*)['"][^'"\r\n]*['"]`),
}

// countFold 大小写无关地统计子串出现次数。
func countFold(s, sub string) int {
	return strings.Count(strings.ToLower(s), strings.ToLower(sub))
}

// psMergeFragments 把同一脚本块的分片按 MessageNumber 拼回一段正文。
//
// Windows 对超长脚本会拆成多条 4104（MessageTotal>1），每条只带一段正文。
// 不拼回去的后果不是漏一点细节，而是判定对象整个错位：恶意逻辑常在脚本中后段
// （前面是无害的函数定义），只看第 1 片会得出「这脚本没问题」的结论。
//
// 同一段脚本重复执行时 ScriptBlockId 相同，所以按 ID 分组同时也完成了去重——
// 一台机器上被跑了 500 次的同一个脚本只会出现一条，而不是刷满整页。
func psMergeFragments(in []psScriptBlock) []psScriptBlock {
	// 保持首次出现顺序：采集侧按时间倒序给进来，最近的事件应当排在报告前面。
	var order []string
	groups := map[string][]psScriptBlock{}
	for _, b := range in {
		key := b.BlockID
		if key == "" {
			// 没有 ScriptBlockId（字段缺失或旧版本）时退回内容做键。
			// 不能退回成「每条都是独立一组」：那样重复执行的脚本会重复上报。
			key = "text:" + b.Script
		}
		if _, ok := groups[key]; !ok {
			order = append(order, key)
		}
		groups[key] = append(groups[key], b)
	}

	out := make([]psScriptBlock, 0, len(order))
	truncated := 0
	for _, key := range order {
		g := groups[key]
		m := g[0]
		if len(g) > 1 {
			sort.SliceStable(g, func(i, j int) bool { return g[i].MsgNum < g[j].MsgNum })
			var sb strings.Builder
			total := 0
			limited := false
			for _, f := range g {
				if f.Script == "" {
					continue
				}
				if total >= psScriptMergedLimit {
					limited = true
					break
				}
				sb.WriteString(f.Script)
				total += len(f.Script)
			}
			m = g[0]
			m.Script = sb.String()
			if len(m.Script) > psScriptMergedLimit {
				m.Script = m.Script[:psScriptMergedLimit]
				limited = true
			}
			if limited {
				truncated++
			}
			// Warning 取整组的并集：只要有一片被 Windows 判定可疑，整段脚本就该带上这个信号。
			for _, f := range g {
				if f.Warning {
					m.Warning = true
					break
				}
			}
			// 时间取最早的那片，即脚本开始记录的时刻。
			for _, f := range g {
				if f.Time != "" && (m.Time == "" || f.Time < m.Time) {
					m.Time = f.Time
				}
			}
		}
		out = append(out, m)
	}
	if truncated > 0 {
		shared.SourceFor(model.DimLogAudit, "Windows 事件日志").HitLimit(
			"PowerShell 脚本块分片", truncated, "部分合并正文达到读取上限")
	}
	return out
}

// psScriptBlockItems 把 4104 记录判定成上报条目。只有命中判据的才产出条目。
//
// 同时跑本模块的 psScriptSigs 和 4688 那张 wlCmdSigs：两张表分工不重叠（见文件头），
// 而攻击者的一段脚本往常同时具备两类特征——正文里既有 shellcode 注入 API，
// 也有 Mimikatz 这种 wlCmdSigs 已覆盖的关键词。只跑一张表就会少半边证据。
func psScriptBlockItems(blocks []psScriptBlock) []model.EventLogItem {
	return psScriptBlockEvidenceItems(blocks, false)
}

func psScriptBlockEvidenceItems(blocks []psScriptBlock, includeContext bool) []model.EventLogItem {
	var out []model.EventLogItem
	var context []model.EventLogItem
	for _, b := range psMergeFragments(blocks) {
		if strings.TrimSpace(b.Script) == "" {
			continue
		}
		var r shared.RiskAccumulator
		r.Merge(psScriptBlockVerdict(b.Script, b.Path != "", b.Warning))
		r.Merge(psCmdSigHits(b.Script))
		lvl, sc, rr := r.Result()
		if sc == 0 {
			if includeContext {
				context = append(context, model.EventLogItem{
					Time: b.Time, Channel: psChannelLabel, EventID: psEventScriptBlock,
					Category: "PowerShell 脚本块", RiskLevel: model.RiskInfo,
					WindowsEvidence: &model.WindowsEventEvidence{ScriptPath: b.Path, Script: b.Script},
				})
			}
			continue
		}
		if len(out) == psMaxItems {
			shared.SourceFor(model.DimLogAudit, "Windows 事件日志").HitLimit(
				"PowerShell 脚本块上报汇总", len(out), "脚本块风险条目达到上报上限")
			break
		}

		// 正文被截断时必须说清，否则「已检查」这个印象会盖过「只检查了前 4000 字符」的事实。
		if b.TrueLen > len(b.Script) {
			rr = append(rr, "该脚本正文共 "+shared.Itoa(b.TrueLen)+" 字符，本次仅判定了前 "+
				shared.Itoa(len(b.Script))+" 字符；完整内容需查事件日志原文（"+psOperationalChannel+" 事件 4104）")
		}
		if b.MsgTotal > 1 {
			rr = append(rr, "该脚本被 Windows 拆为 "+shared.Itoa(b.MsgTotal)+" 条分片记录，本次已按序合并")
		}

		detail := "内存执行（无脚本文件）"
		if b.Path != "" {
			detail = "脚本文件 " + b.Path
		}
		detail += "：" + psScriptSummary(b.Script, 200)

		out = append(out, model.EventLogItem{
			Time:            b.Time,
			Channel:         psChannelLabel,
			EventID:         psEventScriptBlock,
			Category:        "PowerShell 脚本块",
			Detail:          detail,
			RiskLevel:       lvl,
			RiskScore:       sc,
			RiskReasons:     rr,
			WindowsEvidence: &model.WindowsEventEvidence{ScriptPath: b.Path, Script: b.Script},
		})
	}
	return append(out, context...)
}
