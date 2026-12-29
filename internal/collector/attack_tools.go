package collector

import "strings"

// 攻击/红队工具名表。不带平台编译标签，理由同 winlog_sigs.go：这是纯数据，没有任何
// 平台依赖，而放进 *_windows.go 的代价是它永远无法在开发机上验证。它原先住在
// execartifact_windows.go 里，被回收站删除记录的判定复用后移到这里——同一张表在两处
// 各维护一份，迟早会变成两张不一样的表，那时哪一份是准的谁也说不清。

// execSuspectNames 出现即可疑的「明确攻击/红队工具」名（小写子串）。
//
// 刻意不含 rundll32/regsvr32/certutil/wmic/schtasks 等常见 LOLBin——它们在正常系统上
// 天天执行，列为可疑会海量误报；这里只放「执行了基本就等于坏了」的工具。
//
// 两个消费方对它的用法不同，但都依赖这条「命中即可独立定性」的性质：
//   - 程序执行痕迹（Prefetch/UserAssist）：证明这个工具在本机跑过；
//   - 回收站删除记录：证明这个工具在本机存在过，且事后被删——删除动作本身
//     是攻击者收尾的一部分，比单纯发现工具更能说明主观意图。
var execSuspectNames = []string{
	"mimikatz", "psexec", "paexec", "procdump", "lazagne", "cobaltstrike", "beacon",
	"meterpreter", "rubeus", "sharphound", "bloodhound", "frpc", "frps", "ngrok", "chisel",
	"gmer", "pchunter", "powertool", "fscan", "kscan", "adfind", "nbtscan",
	"quarkspwdump", "wce.exe", "sharpdecryptpwd", "nc.exe", "ncat", "netcat",
	"nps.exe", "godzilla", "behinder", "sweetpotato", "juicypotato", "printspoofer",
	"badpotato", "godpotato", "mimi", "secretsdump", "impacket", "responder",
}

// matchAttackTool 返回路径/文件名命中的攻击工具名，未命中返回空串。
// 返回命中的具体名字而不是 bool：报告里「命中攻击工具名」和「命中 mimikatz」
// 是两种东西，后者使用者能直接据此判断，前者还得自己回去翻是哪一条。
//
// 命中必须落在词首。这条约束是实机验证逼出来的：一个卖账号的商品页
// /products/sevengrok-super-account 被判成了「访问已知攻击工具 ngrok」——
// 表里的 ngrok、mimi、beacon 这些短词做纯子串匹配时，会被任何包含它们的
// 长单词吞掉。加了这条之后，浏览器 URL 路径这种自由文本才敢喂给它。
//
// 只卡词首、不卡词尾，是因为工具名后面接数字和后缀是常态：psexec64.exe、
// frpc_0.52、mimikatz.exe 都必须留住。而前面接字母的情形（sevengrok、
// gobeacon）几乎都是另一个词。
func matchAttackTool(name string) string {
	l := strings.ToLower(name)
	for _, t := range execSuspectNames {
		for i := 0; ; {
			j := strings.Index(l[i:], t)
			if j < 0 {
				break
			}
			at := i + j
			if at == 0 || !isASCIILetter(l[at-1]) {
				return t
			}
			i = at + 1
		}
	}
	return ""
}

// execScriptExts 可执行文件与脚本的后缀。
//
// 原名 recycleScriptExts、住在 recyclebin_parse.go 里，浏览器下载记录判定要问同一个
// 问题（「这个文件落地后能不能直接跑起来」）时移到这里。同一张表在两处各维护一份，
// 迟早会变成两张不一样的表——比如某天只在一处补上 .msi，另一处就静默漏检。
//
// 含 .jsp/.php/.aspx/.war 这些 Web 脚本：它们不能双击执行，但落在站点目录里就是
// Webshell，对这两个消费方来说和 .exe 是同一类东西。
var execScriptExts = map[string]bool{
	".exe": true, ".dll": true, ".ps1": true, ".psm1": true, ".bat": true,
	".cmd": true, ".vbs": true, ".js": true, ".hta": true, ".scr": true,
	".jsp": true, ".jspx": true, ".php": true, ".asp": true, ".aspx": true, ".war": true,
	".msi": true, ".lnk": true, ".sh": true, ".py": true, ".jar": true, ".pif": true,
}

// execDirectExts 拿到就能直接跑起来的后缀，是 execScriptExts 的一个子集。
//
// 这个更窄的分类是实机验证逼出来的：判据「可执行文件来自公网裸 IP」用 execScriptExts
// 时，把从 CDN 保存下来的 app.1754545567852.js 也算了进去——浏览器保存网页资源
// 是日常操作，而这类噪声会把同一条判据下真正的 .exe 淹掉。
//
// 边界按「双击或一条命令就能执行」划：.js 归在外面（Windows 的 WSH 确实能跑它，
// 但从浏览器下载到的 .js 绝大多数是网页资源），.py 归在外面（要先有解释器），
// .jsp/.php/.aspx 归在外面（它们要落进站点目录才有意义，那由 isWebPath 单独判）。
var execDirectExts = map[string]bool{
	".exe": true, ".dll": true, ".scr": true, ".msi": true, ".com": true,
	".bat": true, ".cmd": true, ".ps1": true, ".psm1": true, ".vbs": true,
	".hta": true, ".jar": true, ".pif": true, ".lnk": true, ".sh": true,
}
