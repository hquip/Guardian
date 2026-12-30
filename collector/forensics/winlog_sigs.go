package forensics

import "regexp"

// wlCmdSig 4688 进程创建命令行与 4104 脚本块共用的恶意命令行签名。
//
// 不带平台编译标签，便于在非 Windows 开发机上对签名表做回归测试，也让
// PowerShell 4104 脚本块判定（ps_scriptblock_parse.go）直接复用，避免两套签名表漂移。
type wlCmdSig struct {
	re      *regexp.Regexp
	score   int
	label   string
	mitre   string
	cmdOnly bool // 仅在一行命令行（4688）里生效；4104 整段脚本正文由 psScriptSigs 用更细的判据覆盖
}

// wlCmdSigs 恶意命令行签名（按攻击技术语义，跨语言；RE2 线性匹配无回溯爆炸）。
var wlCmdSigs = []wlCmdSig{
	{regexp.MustCompile(`(?i)mimikatz|sekurlsa::|lsadump::|kerberos::|privilege::debug`),
		90, "Mimikatz / 凭据窃取命令", "T1003", false},
	{regexp.MustCompile(`(?i)comsvcs(\.dll)?[,\s]+minidump|procdump.*lsass|nanodump|sqldumper.*lsass`),
		90, "LSASS 内存转储", "T1003.001", false},
	{regexp.MustCompile(`(?i)reg(\.exe)?\s+save\s+hklm\\(sam|system|security)\b`),
		85, "导出 SAM/SYSTEM/SECURITY 注册表凭据库", "T1003.002", false},
	{regexp.MustCompile(`(?i)ntdsutil.*create\s+full|ntdsutil.*ifm|esentutl.*ntds\.dit`),
		90, "NTDS.dit 域凭据库提取", "T1003.003", false},
	{regexp.MustCompile(`(?i)\b(rubeus|invoke-kerberoast|getuserspns|getnpusers|asreproast|kerberoast)\b`),
		85, "Kerberoast / Kerberos 票据攻击", "T1558", false},
	{regexp.MustCompile(`(?i)(set-mppreference\s+.*-disable(realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning|antispyware)|add-mppreference\s+.*-exclusion(path|process|extension)|net1?\s+stop\s+windefend|sc(\.exe)?\s+(stop|config)\s+windefend)`),
		80, "禁用 Defender 或添加排除项", "T1562.001", false},
	// 4104 侧由 psScriptSigs 的 AMSI 条目覆盖更全，这里标 cmdOnly 避免双记分。
	{regexp.MustCompile(`(?i)amsiInitFailed|AmsiUtils`),
		75, "AMSI 绕过", "T1562.001", true},
	{regexp.MustCompile(`(?i)wevtutil(\.exe)?\s+(cl|clear-log)\b|clear-eventlog\b`),
		80, "清除 Windows 事件日志", "T1070.001", false},
	{regexp.MustCompile(`(?i)(vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)|bcdedit(\.exe)?\s+/set.*recoveryenabled\s+no)`),
		85, "删除卷影副本 / 禁用系统恢复", "T1490", false},
	{regexp.MustCompile(`(?i)powershell(\.exe)?\s+.*-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}`),
		70, "PowerShell Base64 编码命令执行", "T1059.001", false},
	// 单行命令行里出现远程下载工具是强信号；但整段运维脚本里孤立的 Invoke-WebRequest 是日常操作，
	// 4104 侧由 psScriptSigs 要求与 IEX 组合出现才触发，故此条标 cmdOnly。
	{regexp.MustCompile(`(?i)((certutil|bitsadmin|mshta|regsvr32|rundll32|curl|wget)(\.exe)?\s+.*(https?|ftp)://|invoke-webrequest|downloadstring|downloadfile)`),
		65, "远程下载/执行", "T1105", true},
	{regexp.MustCompile(`(?i)(mshta(\.exe)?\s+(vbscript:|javascript:|https?://)|regsvr32(\.exe)?\s+.*/i:https?://|rundll32(\.exe)?\s+javascript:|wmic(\.exe)?\s+process\s+call\s+create)`),
		75, "LOLBins 代理执行", "T1218", false},
	{regexp.MustCompile(`(?i)(net1?(\.exe)?\s+user\s+\S+\s+\S+\s+/add|net1?(\.exe)?\s+localgroup\s+(administrators|remote desktop users|domain admins)\s+\S+\s+/add)`),
		70, "命令行创建账号或加入特权组", "T1136.001/T1098", false},
	{regexp.MustCompile(`(?i)\btscon(\.exe)?\s+\d+\s+/dest:`),
		85, "tscon RDP 会话劫持", "T1563.002", false},
	{regexp.MustCompile(`(?i)\b(psexec|wmiexec|smbexec|atexec|dcomexec|evil-winrm)\b|schtasks(\.exe)?\s+/create\s+.*/s\s+\S+`),
		75, "内网横向移动工具/远程执行", "T1021", false},
	{regexp.MustCompile(`(?i)netsh(\.exe)?\s+(advfirewall\s+set\s+.*state\s+off|interface\s+portproxy\s+add)`),
		70, "关闭防火墙或配置端口转发", "T1562.004/T1090", false},
	{regexp.MustCompile(`(?i)\b(sharphound|bloodhound|adfind)\b|nltest(\.exe)?\s+/domain_trusts`),
		65, "域内拓扑与信任关系枚举", "T1087.002", false},
}

// psCmdSigHits 用 wlCmdSigs 扫描 PowerShell 4104 整段脚本正文。
//
// 与 4688 的 wlDetectProcCmdline 不同，这里命中后不 break：整段脚本往往包含
// 「关防护 → 转储凭据 → 建后门账号 → 删卷影」整条攻击链，每一步都要单独列出。
// 标为 cmdOnly 的条目只适用于单行命令行，在此跳过。
func psCmdSigHits(script string) (int, []string) {
	var score int
	var reasons []string
	for _, s := range wlCmdSigs {
		if s.cmdOnly {
			continue
		}
		if s.re.MatchString(script) {
			score += s.score
			reasons = append(reasons, s.label+"（"+s.mitre+"）")
		}
	}
	return score, reasons
}
