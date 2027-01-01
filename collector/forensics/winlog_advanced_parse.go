package forensics

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

// 本文件实现 Windows 安全日志「高级检测」，补齐常规账户/服务/计划任务之外、
// 攻击链中后段的关键事件，全部基于 EventData 结构化命名字段（语言无关，不依赖中文/英文渲染）：
//   - 4624(类型10)  RDP 远程登录            T1021.001
//   - 4648           跨主机显式凭据(横向)     T1021
//   - 4672           敏感权限分配(SeDebug)    —
//   - 4662           DCSync 凭据复制          T1003.006
//   - 4663/4656      LSASS 内存访问(转储)     T1003.001
//   - 5145/5140      管理共享访问(横向)        T1021.002
//   - 4765/4766      SID History 注入         T1134.005
//   - 5136           AD 对象篡改(RBCD/影子凭据/SPN/GPO/ACL DCSync)
//   - 4738/4742      账户属性高危变更(UAC 标志：AS-REP Roast/委派/无密码…)
//   - 4732           加入本地组(用 well-known SID 判特权组，语言无关)
//   - 4688           进程创建命令行恶意签名(MITRE 标注)
//
// MITRE 技术号写入 RiskReasons 文本，自动在 Web/报告/JSON 三处呈现（EventLogItem 无需新增字段）。

// wlReplGUIDs 目录复制控制访问权 GUID：4662 Properties / 5136 nTSecurityDescriptor 含此即 DCSync 信号。
var wlReplGUIDs = []string{
	"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", // DS-Replication-Get-Changes
	"1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", // DS-Replication-Get-Changes-All
	"89e95b76-444d-4c62-991a-0facbeda640c", // DS-Replication-Get-Changes-In-Filtered-Set
}

var wlVirtAcctRE = regexp.MustCompile(`^(DWM|UMFD)-\d+$`)

// wlAdminGroupRE 特权组名兜底匹配（\b 词边界，避免 "badminton" 等子串误命中）。
var wlAdminGroupRE = regexp.MustCompile(`(?i)\badmins?\b|administrators|domain admins|enterprise admins|schema admins|管理员|administratoren|administrateurs`)

// wlSuspShareTgtRE 管理共享内被访问对象若为可执行/脚本，则横向落地嫌疑更高。
var wlSuspShareTgtRE = regexp.MustCompile(`(?i)\.(exe|dll|bat|ps1|vbs|scr)$|PSEXE`)

// wlData 取某事件的 EventData 命名字段（去空白）；缺失返回空串。
func wlData(e rawWinEvent, key string) string {
	if e.Data == nil {
		return ""
	}
	return strings.TrimSpace(e.Data[key])
}

// wlItem 用单一原因构造一个已评分的 EventLogItem。
func wlItem(e rawWinEvent, category string, score int, reason string) model.EventLogItem {
	it := model.EventLogItem{Time: e.Time, Channel: e.Channel, EventID: e.ID, Category: category, Detail: cleanWinMsg(e.Msg),
		WindowsEvidence: windowsPathEvidence(e.Channel, e.ID, e.Data)}
	var r shared.RiskAccumulator
	r.Add(score, reason)
	it.RiskLevel, it.RiskScore, it.RiskReasons = r.Result()
	return it
}

func wlFindingLimit(count, max int, source string) bool {
	if count < max {
		return false
	}
	shared.SourceFor(model.DimLogAudit, "Windows 事件日志").HitLimit(source, max, fmt.Sprintf("风险条目仅保留前 %d 条", max))
	return true
}

func wlConcat(a, b []rawWinEvent) []rawWinEvent {
	out := make([]rawWinEvent, 0, len(a)+len(b))
	out = append(out, a...)
	out = append(out, b...)
	return out
}

func wlDetectRemovableWrites(events []rawWinEvent) []model.EventLogItem {
	var out []model.EventLogItem
	seen := make(map[string]bool)
	for _, event := range events {
		task := strings.ToLower(wlData(event, "AuditTask"))
		if task != "removable storage" && task != "可移动存储" {
			continue
		}
		mask, err := strconv.ParseUint(strings.ToLower(wlData(event, "AccessMask")), 0, 32)
		name := wlData(event, "ObjectName")
		if err != nil || mask&0x6 == 0 || !strings.EqualFold(wlData(event, "ObjectType"), "File") || name == "" || seen[name] {
			continue
		}
		seen[name] = true
		it := wlItem(event, shared.USBWriteCategory, 20, "4663 记录到可移动存储上的写入/追加访问，不代表完整文件已拷贝")
		it.Detail = shared.CleanLine(name)
		out = append(out, it)
		if len(out) >= 60 {
			break
		}
	}
	return out
}

func wlTrim(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func wlUniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// wlMachineAcct 机器/系统/虚拟账户（降噪：不逐条上报）。
func wlMachineAcct(name string) bool {
	n := strings.ToUpper(strings.TrimSpace(name))
	if n == "" || strings.HasSuffix(n, "$") {
		return true
	}
	switch n {
	case "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "-":
		return true
	}
	return wlVirtAcctRE.MatchString(n)
}

func wlContainsReplGUID(s string) bool {
	for _, g := range wlReplGUIDs {
		if strings.Contains(s, g) {
			return true
		}
	}
	return false
}

// wlCoreLogChannels 核心/安全相关日志通道：被清除属强反取证信号。
// 其它(应用自定义 Operational/Verbose 等)通道清除多为应用自身轮转/重置，仅作关注。
var wlCoreLogChannels = map[string]bool{
	"security": true, "system": true, "application": true, "setup": true,
}

// ── 104：日志被清除（按被清通道分级）──
func wlDetectLogClear(evts []rawWinEvent) []model.EventLogItem {
	var out []model.EventLogItem
	for _, e := range evts {
		if wlFindingLimit(len(out), 40, "日志清除") {
			break
		}
		ch := strings.TrimSpace(wlData(e, "Channel"))
		switch {
		case wlCoreLogChannels[strings.ToLower(ch)]:
			out = append(out, wlItem(e, "核心日志被清除", 80, "核心日志["+ch+"]被清除（反取证，强入侵指征）"))
		case ch == "":
			out = append(out, wlItem(e, "日志被清除", 45, "日志被清除（未能识别通道，留意）"))
		default:
			out = append(out, wlItem(e, "应用日志被清除", 25, "应用日志通道["+ch+"]被清除（应用自身轮转/重置常见，关注）"))
		}
	}
	return out
}

// ── 4624 类型10：RDP 远程登录 ──
func wlDetectRDP(evts []rawWinEvent) []model.EventLogItem {
	var out []model.EventLogItem
	seen := map[string]bool{}
	for _, e := range evts {
		if wlData(e, "LogonType") != "10" {
			continue
		}
		acct := wlData(e, "TargetUserName")
		if wlMachineAcct(acct) {
			continue
		}
		ip := wlData(e, "IpAddress")
		key := strings.ToLower(acct) + "|" + ip
		if seen[key] {
			continue
		}
		seen[key] = true
		if wlFindingLimit(len(out), 40, "RDP 远程登录") {
			break
		}
		reason := "RDP 远程交互登录（4624 类型10）：账户 " + acct
		if ip != "" && ip != "-" {
			reason += " 来自 " + ip
		}
		reason += "（T1021.001 远程桌面，留意横向移动）"
		it := wlItem(e, "RDP 远程登录", 55, reason)
		it.Detail = winLogonDetail(acct, ip, it.Detail)
		out = append(out, it)
	}
	return out
}

// ── 4648：跨主机显式凭据登录（连本机为 runas/服务噪声，过滤）──
func wlDetectExplicitCred(evts []rawWinEvent, host string) []model.EventLogItem {
	var out []model.EventLogItem
	seen := map[string]bool{}
	for _, e := range evts {
		server := wlData(e, "TargetServerName")
		su := strings.ToUpper(server)
		if server == "" || su == "LOCALHOST" || su == "127.0.0.1" || su == "::1" || su == "-" || su == host {
			continue
		}
		tgt := wlData(e, "TargetUserName")
		subj := wlData(e, "SubjectUserName")
		key := strings.ToLower(tgt + "|" + server)
		if seen[key] {
			continue
		}
		seen[key] = true
		if wlFindingLimit(len(out), 40, "跨主机显式凭据") {
			break
		}
		it := wlItem(e, "跨主机显式凭据", 60,
			"跨主机显式凭据登录：以 "+tgt+" 连 "+server+"（发起者 "+subj+"，T1021 横向移动）")
		it.Detail = winEventDetail(it.Detail, "目标主机", server, "目标账号", tgt, "发起者", subj)
		out = append(out, it)
	}
	return out
}

// ── 4672：敏感权限分配（按账户聚合）──
func wlDetectSensitivePriv(evts []rawWinEvent) []model.EventLogItem {
	type agg struct {
		ev    rawWinEvent
		n     int
		debug bool
	}
	m := map[string]*agg{}
	var order []string
	for _, e := range evts {
		acct := wlData(e, "SubjectUserName")
		if wlMachineAcct(acct) {
			continue
		}
		k := strings.ToLower(acct)
		a := m[k]
		if a == nil {
			a = &agg{ev: e}
			m[k] = a
			order = append(order, k)
		}
		a.n++
		if strings.Contains(strings.ToLower(wlData(e, "PrivilegeList")), "sedebugprivilege") {
			a.debug = true
		}
	}
	var out []model.EventLogItem
	for _, k := range order {
		if wlFindingLimit(len(out), 40, "敏感权限分配") {
			break
		}
		a := m[k]
		acct := wlData(a.ev, "SubjectUserName")
		score, note := 35, ""
		if a.debug {
			score, note = 45, " [令牌含 SeDebugPrivilege，不代表已使用该权限]"
		}
		out = append(out, wlItem(a.ev, "敏感权限分配", score,
			fmt.Sprintf("敏感权限分配：%s 共 %d 次%s（4672）", acct, a.n, note)))
	}
	return out
}

// ── 4662：DCSync 凭据复制（Properties 含目录复制 GUID + 非机器账户）──
func wlDetectDCSync(evts []rawWinEvent) []model.EventLogItem {
	var out []model.EventLogItem
	for _, e := range evts {
		props := strings.ToLower(wlData(e, "Properties"))
		if props == "" {
			props = strings.ToLower(e.Msg)
		}
		if !wlContainsReplGUID(props) {
			continue
		}
		acct := wlData(e, "SubjectUserName")
		if wlMachineAcct(acct) || strings.HasPrefix(strings.ToUpper(acct), "MSOL_") {
			continue // DC 机器账户 / AzureAD Connect 合法复制
		}
		if wlFindingLimit(len(out), 20, "DCSync 凭据复制") {
			break
		}
		out = append(out, wlItem(e, "DCSync 凭据复制", 90,
			"DCSync 凭据复制：账户 "+acct+" 请求域目录复制权限（疑似窃取域哈希，T1003.006）"))
	}
	return out
}

// ── 4663/4656：LSASS 内存访问（凭据转储）──
func wlDetectLSASS(evts []rawWinEvent) []model.EventLogItem {
	var out []model.EventLogItem
	seen := map[string]bool{}
	for _, e := range evts {
		obj := strings.ToLower(wlData(e, "ObjectName"))
		if !strings.HasSuffix(obj, "lsass.exe") {
			continue
		}
		proc := wlData(e, "ProcessName")
		if proc == "" {
			proc = "?"
		}
		key := strings.ToLower(proc + "|" + wlData(e, "SubjectUserName"))
		if seen[key] {
			continue
		}
		seen[key] = true
		if wlFindingLimit(len(out), 30, "LSASS 内存访问") {
			break
		}
		out = append(out, wlItem(e, "LSASS 内存访问", 65,
			"LSASS 内存访问：进程 "+proc+" 打开 lsass.exe（疑似凭据转储，T1003.001）"))
	}
	return out
}

// ── 5145/5140：管理共享访问（横向移动）──
func wlDetectAdminShare(evts []rawWinEvent) []model.EventLogItem {
	var out []model.EventLogItem
	seen := map[string]bool{}
	for _, e := range evts {
		share := wlData(e, "ShareName")
		su := strings.ToUpper(share)
		if !strings.HasSuffix(su, "$") || strings.HasSuffix(su, "IPC$") {
			continue // 仅盯管理共享($结尾)，排除 IPC$ 噪声
		}
		tgt := wlData(e, "RelativeTargetName")
		ip := wlData(e, "IpAddress")
		key := strings.ToLower(share + "|" + tgt + "|" + ip)
		if seen[key] {
			continue
		}
		seen[key] = true
		if wlFindingLimit(len(out), 40, "管理共享访问") {
			break
		}
		score := 40
		if wlSuspShareTgtRE.MatchString(tgt) {
			score = 60
		}
		desc := "管理共享访问：" + share
		if tgt != "" {
			desc += "\\" + tgt
		}
		if ip != "" && ip != "-" {
			desc += " 来自 " + ip
		}
		desc += "（T1021.002 横向移动）"
		it := wlItem(e, "管理共享访问", score, desc)
		source := ""
		if addr := shared.CorrelationIP(ip); addr.IsValid() {
			source = addr.String()
		}
		if tgt != "" {
			it.Detail = winEventDetail(it.Detail, "相对目标", tgt)
		}
		it.Detail = winEventDetail(it.Detail, "来源IP", source, "共享", share, "登录账号", wlData(e, "SubjectUserName"))
		out = append(out, it)
	}
	return out
}

// ── 4765/4766：SID History 注入（域内提权/持久化）──
func wlDetectSIDHistory(evts []rawWinEvent) []model.EventLogItem {
	var out []model.EventLogItem
	for _, e := range evts {
		if wlFindingLimit(len(out), 20, "SID History") {
			break
		}
		src := wlData(e, "SourceUserName")
		if src == "" {
			src = "?"
		}
		tgt := wlData(e, "TargetUserName")
		if tgt == "" {
			tgt = "?"
		}
		act := "注入"
		if e.ID == 4766 {
			act = "添加失败"
		}
		out = append(out, wlItem(e, "SID History", 65,
			"SID History "+act+"："+src+" → "+tgt+"（域内提权/持久化，迁移场景例外，T1134.005）"))
	}
	return out
}

type wlADSig struct {
	score int
	label string
	mitre string
}

// wlADAttrSigs 5136 中写入即高危的命名 AD 属性（小写）。
var wlADAttrSigs = map[string]wlADSig{
	"msds-allowedtoactonbehalfofotheridentity": {60, "资源型约束委派(RBCD)配置", "T1098"},
	"msds-keycredentiallink":                   {90, "Shadow Credentials(msDS-KeyCredentialLink)写入—影子凭据持久化", "T1556.005"},
	"serviceprincipalname":                     {35, "servicePrincipalName 修改(SPN 操纵，疑似 Kerberoast 准备/DCShadow)", "T1098"},
}

// ── 5136：AD 目录对象修改（仅命名高危属性/对象上报，普通改动不报）──
func wlDetectADObjMod(evts []rawWinEvent) []model.EventLogItem {
	var out []model.EventLogItem
	seen := map[string]bool{}
	for _, e := range evts {
		attr := strings.ToLower(wlData(e, "AttributeLDAPDisplayName"))
		obj := wlData(e, "ObjectDN")
		if obj == "" {
			obj = "?"
		}
		val := strings.ToLower(wlData(e, "AttributeValue"))

		var sig wlADSig
		ok := false
		switch {
		case attr == "ntsecuritydescriptor" && wlContainsReplGUID(val):
			sig, ok = wlADSig{90, "nTSecurityDescriptor 授予目录复制(DCSync)权限—ACL 后门", "T1098"}, true
		case strings.Contains(strings.ToUpper(obj), "CN=POLICIES,CN=SYSTEM"):
			lbl := "敏感 GPO 修改"
			if attr != "" {
				lbl += "(" + attr + ")"
			}
			sig, ok = wlADSig{60, lbl + "—域策略篡改", "T1484.001"}, true
		default:
			if s, found := wlADAttrSigs[attr]; found {
				sig, ok = s, true
			}
		}
		if !ok {
			continue
		}
		key := attr + "|" + obj + "|" + sig.mitre
		if seen[key] {
			continue
		}
		seen[key] = true
		if wlFindingLimit(len(out), 40, "AD 对象篡改") {
			break
		}
		out = append(out, wlItem(e, "AD 对象篡改", sig.score, sig.label+"：对象 "+obj+"（"+sig.mitre+"）"))
	}
	return out
}

type wlUACFlag struct {
	code  string
	desc  string
	mitre string
}

// wlUACFlags 4738/4742 UserAccountControl 变更里的可疑标志（Windows %%NNNN 替换码，语言无关）。
var wlUACFlags = []wlUACFlag{
	{"%%2082", "密码无需填写(PasswordNotRequired)", "T1098"},
	{"%%2050", "密码无需填写(PasswordNotRequired)", "T1098"},
	{"%%2096", "无需Kerberos预验证(DontReqPreAuth)", "T1558.004"},
	{"%%2064", "无需Kerberos预验证(DontReqPreAuth)", "T1558.004"},
	{"%%2091", "可逆加密存储密码", "T1098"},
	{"%%2059", "可逆加密存储密码", "T1098"},
	{"%%2093", "受信任用于委派(TrustedForDelegation)", "T1134.001"},
	{"%%2098", "受信任用于约束委派(TrustToAuth)", "T1134.001"},
}

// ── 4738/4742：账户/计算机账户属性高危变更（为后续攻击铺路）──
func wlDetectAcctModified(evts []rawWinEvent) []model.EventLogItem {
	var out []model.EventLogItem
	seen := map[string]bool{}
	for _, e := range evts {
		uac := wlData(e, "UserAccountControl")
		if uac == "" {
			uac = wlData(e, "NewUacValue")
		}
		if uac == "" {
			uac = e.Msg // 兜底：从渲染文本搜 %%NNNN
		}
		var descs []string
		var mitre string
		deleg := false
		for _, f := range wlUACFlags {
			if strings.Contains(uac, f.code) {
				descs = append(descs, f.desc)
				if mitre == "" {
					mitre = f.mitre
				}
				if strings.Contains(f.desc, "委派") {
					deleg = true
				}
			}
		}
		if len(descs) == 0 {
			continue
		}
		acct := wlData(e, "TargetUserName")
		if acct == "" {
			acct = "?"
		}
		subj := wlData(e, "SubjectUserName")
		if subj == "" {
			subj = "?"
		}
		// DC 机器账户自身委派变更属合法（操作者也是机器账户时跳过）
		if strings.HasSuffix(acct, "$") && deleg && strings.HasSuffix(subj, "$") {
			continue
		}
		flagDesc := strings.Join(wlUniq(descs), "; ")
		key := strings.ToLower(acct) + "|" + flagDesc
		if seen[key] {
			continue
		}
		seen[key] = true
		if wlFindingLimit(len(out), 40, "账户属性高危变更") {
			break
		}
		score := 40
		if strings.HasSuffix(acct, "$") || deleg {
			score = 60
		}
		out = append(out, wlItem(e, "账户属性高危变更", score,
			"账户属性高危变更："+acct+" — "+flagDesc+"（操作者 "+subj+"，"+mitre+"）"))
	}
	return out
}

// wlAdminGroupSID 用 well-known SID 判定特权组（语言无关，优于本地化组名匹配）。
func wlAdminGroupSID(sid string) bool {
	s := strings.ToUpper(strings.TrimSpace(sid))
	if s == "S-1-5-32-544" || s == "S-1-5-32-551" { // 内置 Administrators / Backup Operators
		return true
	}
	// 域内特权组 RID 后缀：512 Domain Admins / 519 Enterprise Admins / 518 Schema Admins / 520 Group Policy Creator Owners
	for _, suf := range []string{"-512", "-519", "-518", "-520"} {
		if strings.HasSuffix(s, suf) {
			return true
		}
	}
	return false
}

func wlLocalSystem(e rawWinEvent) bool {
	return strings.EqualFold(wlData(e, "SubjectUserSid"), "S-1-5-18")
}

// ── 4732：账户加入本地组（特权组用 SID 判定 → 提权信号）──
func wlDetectAdminGroupAdd(evts []rawWinEvent) []model.EventLogItem {
	var out []model.EventLogItem
	for _, e := range evts {
		if wlFindingLimit(len(out), 40, "加入本地组") {
			break
		}
		grp := wlData(e, "TargetUserName") // 4732 组名在 TargetUserName
		member := wlData(e, "MemberName")
		if member == "" {
			member = wlData(e, "MemberSid")
		}
		if member == "" {
			member = "?"
		}
		subj := wlData(e, "SubjectUserName")
		admin := wlAdminGroupSID(wlData(e, "TargetSid")) || wlAdminGroupRE.MatchString(grp)
		score, tail := 35, ""
		if admin {
			score, tail = 70, " — 特权组提权(T1098)"
			if wlLocalSystem(e) {
				score, tail = 45, " — 本地 SYSTEM 修改特权组，需核实是否为部署或维护"
			}
		}
		gname := grp
		if gname == "" {
			gname = "?"
		}
		out = append(out, wlItem(e, "加入本地组", score,
			"账户 "+member+" 加入本地组 "+gname+"（操作者 "+subj+"，4732）"+tail))
	}
	return out
}

// wlCmdSig / wlCmdSigs 已移至 winlog_sigs.go（不带平台标签，便于对签名表做测试）。

// ── 4688：进程创建命令行恶意签名（结构化 CommandLine 优先，兜底通用特征）──
func wlDetectProcCmdline(evts []rawWinEvent) []model.EventLogItem {
	var out []model.EventLogItem
	const trafficLimit = 20
	var trafficItems []model.EventLogItem
	seen := map[string]bool{}
	for _, e := range evts {
		text := strings.TrimSpace(wlData(e, "NewProcessName") + " " + wlData(e, "CommandLine"))
		if text == "" {
			text = e.Msg
		}
		command := strings.TrimSpace(wlData(e, "CommandLine"))
		traffic := shared.TrafficCommandReasons(command)
		matchedSig := false
		for _, s := range wlCmdSigs {
			if !s.re.MatchString(text) {
				continue
			}
			matchedSig = true
			key := s.label + "|" + wlTrim(text, 120)
			if !seen[key] {
				if wlFindingLimit(len(out), 60, "可疑进程创建") {
					return append(out, trafficItems...)
				}
				seen[key] = true
				it := wlItem(e, "可疑进程创建", s.score, s.label+"（进程创建 4688，"+s.mitre+"）")
				it.RiskReasons = append(it.RiskReasons, traffic...)
				out = append(out, it)
			}
			break
		}
		if matchedSig {
			continue
		}
		// 兜底：通用高危特征（编码执行/反弹 shell/挖矿等）
		low := strings.ToLower(text)
		hit, ok := shared.MatchAny(low, shared.SuspiciousCmd)
		if !ok {
			hit, ok = shared.MatchAny(low, shared.MinerNames)
		}
		if !ok {
			key := "traffic|" + wlTrim(command, 120)
			if len(traffic) > 0 && len(trafficItems) < trafficLimit && !seen[key] {
				seen[key] = true
				it := wlItem(e, "数据归集、传输或洪泛命令", 15, traffic[0])
				it.Detail = "进程创建事件 (4688)"
				it.RiskReasons = traffic
				trafficItems = append(trafficItems, it)
			}
			continue
		}
		key := "generic|" + wlTrim(text, 120)
		if seen[key] {
			continue
		}
		if wlFindingLimit(len(out), 60, "可疑进程创建") {
			break
		}
		seen[key] = true
		it := wlItem(e, "可疑进程创建", 60, "进程创建命令行含高危特征: "+strings.TrimSpace(hit))
		it.RiskReasons = append(it.RiskReasons, traffic...)
		out = append(out, it)
	}
	return append(out, trafficItems...)
}
