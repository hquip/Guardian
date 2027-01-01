package forensics

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"guardian/collector/shared"
	"guardian/model"
	"guardian/rules"
)

// winEventMeta 关键安全事件 ID -> 中文含义 / 基础风险分 / 命中原因。
// 参考 Windows 安全日志审计：账户管理、安全组、计划任务、服务、审计策略、日志清除等。
var winEventMeta = map[int]struct {
	cat    string
	score  int
	reason string
}{
	1102: {"安全日志被清除", 90, "安全日志被清除（反取证，强入侵指征）"},
	// 104（日志被清除）改由 wlDetectLogClear 按"被清通道"分级：核心通道=高危，应用通道=关注。
	4720: {"创建用户账户", 60, "创建了新用户账户（4720）"},
	4722: {"启用用户账户", 35, "启用了用户账户（4722）"},
	4723: {"用户更改密码", 15, "尝试更改自身密码（4723）"},
	4724: {"重置账户密码", 35, "重置了账户密码（4724）"},
	4725: {"禁用用户账户", 25, "禁用了用户账户（4725）"},
	4726: {"删除用户账户", 40, "删除了用户账户（4726）"},
	4728: {"加入全局特权组", 60, "将账户加入特权全局组（提权，4728）"},
	4756: {"加入通用特权组", 60, "将账户加入特权通用组（提权，4756）"},
	4697: {"安装新服务", 55, "安装了新服务（常见后门持久化，4697）"},
	4698: {"创建计划任务", 50, "创建计划任务（常见持久化，4698）"},
	4699: {"删除计划任务", 30, "删除计划任务（4699）"},
	4702: {"更新计划任务", 30, "更新计划任务（4702）"},
	4719: {"审计策略被更改", 60, "系统审计策略被更改（反取证，4719）"},
	7045: {"安装新服务", 55, "安装了新服务（常见后门持久化，7045）"},
}

// WindowsLogEvent is the normalized input to Guardian's Windows log rules.
type WindowsLogEvent struct {
	Time     string `json:"time"`
	ID       int    `json:"id"`
	Channel  string `json:"channel"`
	Provider string `json:"provider,omitempty"`
	RecordID uint64 `json:"recordId,omitempty"`
	Msg      string `json:"msg"`
	// Data 为该事件的 EventData 命名字段（语言无关），由 PowerShell 侧从事件 XML 提取。
	// 高级检测（DCSync/LSASS/RDP/管理共享/UAC 标志等）据此判定，不依赖中文/英文渲染文本。
	Data map[string]string `json:"data"`
}

type rawWinEvent = WindowsLogEvent

// IsOfflineWindowsEvent reports whether an offline event is used by the log rules.
func IsOfflineWindowsEvent(channel string, id int) bool {
	switch channel {
	case "Security":
		switch id {
		case 1102, 4624, 4625, 4648, 4662, 4688, 4697, 4698, 4720, 4728, 4732, 4756, 4769, 5140, 5145:
			return true
		}
	case "System":
		return id == 104 || id == 7045
	case winExtSysmon:
		return id == 1 || id == 10
	case psOperationalChannel, "PowerShellCore/Operational":
		return id == psEventScriptBlock
	}
	return false
}

// ScoreOfflineWindowsEvents scores one evidence host's events, newest first.
// It does not consult the live system or its PowerShell logging configuration.
func ScoreOfflineWindowsEvents(events []WindowsLogEvent, computer string) []model.EventLogItem {
	var core []rawWinEvent
	var extended []winExtEvent
	for _, e := range events {
		if !IsOfflineWindowsEvent(e.Channel, e.ID) {
			continue
		}
		if e.Channel == winExtSysmon || (e.Channel == "Security" && (e.ID == 4624 || e.ID == 4769)) {
			extended = append(extended, winExtEvent{Time: e.Time, ID: e.ID, Channel: e.Channel, Provider: e.Provider, Msg: e.Msg, Data: e.Data})
		}
		if e.Channel != winExtSysmon && e.ID != 4769 {
			core = append(core, e)
		}
	}
	out, candidates, _ := scoreWinEvents(core, strings.ToUpper(strings.TrimSpace(computer)))
	out = finalizeWinEvents(append(out, scoreWinExtEvents(extended)...), candidates, nil)
	return slices.DeleteFunc(out, func(e model.EventLogItem) bool {
		return e.RiskLevel == model.RiskInfo && e.WindowsEvidence != nil
	})
}

func scoreWinEvents(raw []rawWinEvent, host string) (out, logonCandidates []model.EventLogItem, scriptBlockCount int) {
	scope := shared.SourceFor(model.DimLogAudit, "Windows 事件日志")
	byID := map[int][]rawWinEvent{}
	for _, e := range raw {
		if e.Channel == rules.SigmaWindowsPowerShellCore && e.ID == psEventScriptBlock {
			continue
		}
		byID[e.ID] = append(byID[e.ID], e)
	}

	out = []model.EventLogItem{}

	// 普通关键事件：按 ID 映射评分，每类最多保留 40 条（Get-WinEvent 已按时间倒序）。
	for id, meta := range winEventMeta {
		evts := byID[id]
		if len(evts) > 40 {
			scope.HitLimit(fmt.Sprintf("事件 %d", id), 40, "仅呈现最近 40 条同类事件")
			evts = evts[:40]
		}
		for _, e := range evts {
			item := model.EventLogItem{
				Time:            e.Time,
				Channel:         e.Channel,
				EventID:         id,
				Category:        meta.cat,
				Detail:          cleanWinMsg(e.Msg),
				WindowsEvidence: windowsPathEvidence(e.Channel, e.ID, e.Data),
			}
			var r shared.RiskAccumulator
			score, reason := meta.score, meta.reason
			switch id {
			case 7045:
				item.Detail = winEventDetail(item.Detail,
					"服务名", wlData(e, "ServiceName"), "路径", wlData(e, "ImagePath"), "账号", wlData(e, "AccountName"))
			case 4720:
				if wlLocalSystem(e) {
					score, reason = 35, "本地 SYSTEM 创建了用户账户（4720），需核实是否为部署或维护"
				}
			case 4728, 4756:
				if !wlAdminGroupSID(wlData(e, "TargetSid")) && !wlAdminGroupRE.MatchString(wlData(e, "TargetUserName")) {
					score, reason = 35, "用户加入安全组，未发现已知特权组标识"
					item.Category = "加入安全组"
				}
			}
			r.Add(score, reason)
			item.RiskLevel, item.RiskScore, item.RiskReasons = r.Result()
			out = append(out, item)
		}
	}

	// 4625 登录失败：聚合为一条，按次数判定爆破强度。
	if fails := byID[4625]; len(fails) > 0 {
		cnt := len(fails)
		var r shared.RiskAccumulator
		switch {
		case cnt >= 20:
			r.Add(70, fmt.Sprintf("共 %d 次登录失败（疑似暴力破解）", cnt))
		case cnt >= 5:
			r.Add(40, fmt.Sprintf("共 %d 次登录失败（疑似口令尝试）", cnt))
		default:
			r.Add(15, fmt.Sprintf("共 %d 次登录失败", cnt))
		}
		item := model.EventLogItem{
			Time:     fails[0].Time,
			Channel:  "Security",
			EventID:  4625,
			Category: "登录失败 / 爆破",
			Detail:   cleanWinMsg(fails[0].Msg),
		}
		item.RiskLevel, item.RiskScore, item.RiskReasons = r.Result()
		out = append(out, item)

		// 按来源 IP / 被打账号聚合 TopN，定位爆破源（语言无关，取自 EventData）。
		byIP := map[string]int{}
		byAcct := map[string]int{}
		lastSeen := map[string]string{}
		lastAcct := map[string]string{}
		ipFailures := map[string][]time.Time{}
		accountFailures := map[string][]time.Time{}
		for _, e := range fails {
			at := shared.WinLogonTime(e.Time)
			if ip := strings.TrimSpace(e.Data["IpAddress"]); ip != "" && ip != "-" {
				byIP[ip]++
				if !at.IsZero() {
					ipFailures[ip] = append(ipFailures[ip], at)
				}
				if lastSeen[ip] == "" {
					lastSeen[ip] = e.Time
				}
			}
			if acct := strings.TrimSpace(e.Data["TargetUserName"]); acct != "" && acct != "-" {
				acct = strings.ToLower(acct)
				byAcct[acct]++
				if !at.IsZero() {
					accountFailures[acct] = append(accountFailures[acct], at)
				}
				if lastAcct[acct] == "" {
					lastAcct[acct] = e.Time
				}
			}
		}
		if len(byIP) > 10 {
			scope.HitLimit("登录失败来源 IP", 10, "仅呈现失败次数最多的 10 个来源")
		}
		if len(byAcct) > 10 {
			scope.HitLimit("登录失败目标账号", 10, "仅呈现失败次数最多的 10 个账号")
		}
		for _, kv := range topNCounts(byIP, 10) {
			times := ipFailures[kv.k]
			sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
			score := 30
			if kv.n >= 20 {
				score = 75
			} else if kv.n >= 5 {
				score = 50
			}
			it := model.EventLogItem{Time: lastSeen[kv.k], Channel: "Security", EventID: 4625, Category: "爆破来源 IP",
				Detail: winLogonDetail("", kv.k, fmt.Sprintf("来源 %s 共 %d 次登录失败", kv.k, kv.n)), WinFailures: times}
			var rr shared.RiskAccumulator
			rr.Add(score, fmt.Sprintf("疑似爆破源 %s：%d 次失败登录", kv.k, kv.n))
			it.RiskLevel, it.RiskScore, it.RiskReasons = rr.Result()
			out = append(out, it)
		}
		for _, kv := range topNCounts(byAcct, 10) {
			times := accountFailures[kv.k]
			sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
			score := 25
			if kv.n >= 20 {
				score = 55
			} else if kv.n >= 5 {
				score = 40
			}
			it := model.EventLogItem{Time: lastAcct[kv.k], Channel: "Security", EventID: 4625, Category: "被爆破账号",
				Detail: winLogonDetail(kv.k, "", fmt.Sprintf("账号 %s 被尝试 %d 次", kv.k, kv.n)), WinFailures: times}
			var rr shared.RiskAccumulator
			rr.Add(score, fmt.Sprintf("账号 %s 遭 %d 次口令尝试", kv.k, kv.n))
			it.RiskLevel, it.RiskScore, it.RiskReasons = rr.Result()
			out = append(out, it)
		}
		for _, e := range byID[4624] {
			acct, ip := wlData(e, "TargetUserName"), wlData(e, "IpAddress")
			if wlMachineAcct(acct) {
				continue
			}
			addr, err := netip.ParseAddr(ip)
			if err != nil || addr.IsLoopback() || addr.IsUnspecified() || byIP[ip] == 0 && byAcct[strings.ToLower(acct)] == 0 {
				continue
			}
			var category string
			switch wlData(e, "LogonType") {
			case "3":
				category = "网络登录成功"
			case "10":
				category = "RDP 远程登录"
			default:
				continue
			}
			it := wlItem(e, category, 0, "与失败登录共享来源或账户的登录样本（4624）")
			it.Detail = winLogonDetail(acct, ip, it.Detail)
			logonCandidates = append(logonCandidates, it)
		}
	}

	// 高级检测（语言无关，基于 EventData 结构化字段）：凭据访问 / 横向移动 / 域攻击 / 提权铺垫。
	out = append(out, wlDetectRDP(byID[4624])...)
	out = append(out, wlDetectExplicitCred(byID[4648], host)...)
	out = append(out, wlDetectSensitivePriv(byID[4672])...)
	out = append(out, wlDetectDCSync(byID[4662])...)
	out = append(out, wlDetectLSASS(wlConcat(byID[4663], byID[4656]))...)
	out = append(out, wlDetectRemovableWrites(byID[4663])...)
	out = append(out, wlDetectAdminShare(wlConcat(byID[5145], byID[5140]))...)
	out = append(out, wlDetectSIDHistory(wlConcat(byID[4765], byID[4766]))...)
	out = append(out, wlDetectADObjMod(byID[5136])...)
	out = append(out, wlDetectAcctModified(wlConcat(byID[4738], byID[4742]))...)
	out = append(out, wlDetectAdminGroupAdd(byID[4732])...)
	// 104 日志清除：按被清通道分级（核心通道=高危，应用通道=关注），避免应用日志轮转误报为高危。
	out = append(out, wlDetectLogClear(byID[104])...)
	// 4688 进程创建：命中 MITRE 标注的恶意命令签名才上报（避免海量噪声）。
	out = append(out, wlDetectProcCmdline(byID[4688])...)
	// 4104 脚本块：查的是脚本正文本体，补 4688 命令行看不见的那部分——
	// 入口命令往往干净得像正常运维（powershell -File update.ps1），恶意逻辑全在脚本体内。
	out = append(out, wlDetectScriptBlock(byID[psEventScriptBlock])...)

	return out, logonCandidates, len(byID[psEventScriptBlock])
}

func finalizeWinEvents(out, logonCandidates []model.EventLogItem, raw []rawWinEvent) []model.EventLogItem {
	var context []model.EventLogItem
	byID := make(map[int][]rawWinEvent)
	for _, e := range raw {
		switch e.ID {
		case 4688, 4625, 4624:
			byID[e.ID] = append(byID[e.ID], e)
		}
	}
	context = append(context, winPathContextEvents(byID[4688], out, "进程创建记录")...)
	context = append(context, winPathContextEvents(byID[4625], out, "登录失败记录")...)
	context = append(context, winPathContextEvents(byID[4624], out, "登录成功记录")...)
	out = slices.DeleteFunc(out, func(e model.EventLogItem) bool {
		if e.WindowsEvidence != nil && e.RiskLevel == model.RiskInfo {
			context = append(context, e)
			return true
		}
		return false
	})
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].Time > out[j].Time
	})
	out = ApplyEventLogCap(out, EventLogMaxWindows)
	for _, logon := range shared.RelatedWindowsLogons(out, logonCandidates) {
		logon.WindowsEvidence = nil
		out = append(out, logon)
	}
	return append(out, context...)
}

func winPathContextEvents(raw []rawWinEvent, scored []model.EventLogItem, category string) []model.EventLogItem {
	type key struct {
		at       string
		id       int
		evidence model.WindowsEventEvidence
	}
	seen := make(map[key]bool)
	for _, e := range scored {
		if e.WindowsEvidence != nil {
			seen[key{e.Time, e.EventID, *e.WindowsEvidence}] = true
		}
	}
	var out []model.EventLogItem
	for _, e := range raw {
		w := windowsPathEvidence(e.Channel, e.ID, e.Data)
		if w == nil || e.ID != 4688 && wlMachineAcct(w.User) {
			continue
		}
		k := key{e.Time, e.ID, *w}
		if !seen[k] {
			seen[k] = true
			out = append(out, model.EventLogItem{Time: e.Time, Channel: e.Channel, EventID: e.ID,
				Category: category, RiskLevel: model.RiskInfo, WindowsEvidence: w})
		}
	}
	return out
}

type kvCount struct {
	k string
	n int
}

// topNCounts 把计数 map 按次数降序（同次数按键名升序）取前 n 项。
func topNCounts(m map[string]int, n int) []kvCount {
	arr := make([]kvCount, 0, len(m))
	for k, v := range m {
		arr = append(arr, kvCount{k, v})
	}
	sort.Slice(arr, func(i, j int) bool {
		if arr[i].n != arr[j].n {
			return arr[i].n > arr[j].n
		}
		return arr[i].k < arr[j].k
	})
	if len(arr) > n {
		arr = arr[:n]
	}
	return arr
}

func cleanWinMsg(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " | ")
	s = strings.ReplaceAll(s, "\n", " | ")
	s = strings.ReplaceAll(s, "\r", " | ")
	return strings.TrimSpace(s)
}

func winEventDetail(detail string, fields ...string) string {
	var b strings.Builder
	for i := 0; i < len(fields); i += 2 {
		b.WriteString(fields[i])
		b.WriteByte('=')
		b.WriteString(strings.Map(func(r rune) rune {
			if r == '；' || r < ' ' {
				return -1
			}
			return r
		}, fields[i+1]))
		b.WriteString("；")
	}
	b.WriteString(detail)
	return b.String()
}

func winLogonDetail(account, ip, detail string) string {
	account = strings.Map(func(r rune) rune {
		if r == '；' || r < ' ' {
			return -1
		}
		return r
	}, account)
	if account == "-" {
		account = ""
	}
	addr, err := netip.ParseAddr(ip)
	ip = ""
	if err == nil {
		ip = addr.Unmap().String()
	}
	return "登录账号=" + account + "；来源IP=" + ip + "；" + detail
}

// wlDetectScriptBlock 把 4104 事件转成判定输入，判定本身在 ps_scriptblock_parse.go 里。
//
// 这里刻意只做字段提取而不夹带任何判据：签名匹配、混淆打分、分片合并全在不带平台标签
// 的 ps_scriptblock_parse.go，在线查询和离线 EVTX 共用同一套判据。
func wlDetectScriptBlock(evts []rawWinEvent) []model.EventLogItem {
	blocks := make([]psScriptBlock, 0, len(evts))
	truncated := 0
	for _, e := range evts {
		script := e.Data[psFieldScriptText]
		if len(script) > psScriptTextLimit {
			if units := utf16.Encode([]rune(script)); len(units) > psScriptTextLimit {
				script = string(utf16.Decode(units[:psScriptTextLimit]))
			}
		}
		if strings.TrimSpace(script) == "" {
			continue
		}
		trueLen := psAtoi(wlData(e, psFieldTextLen))
		if trueLen > psScriptTextLimit {
			truncated++
		}
		blocks = append(blocks, psScriptBlock{
			Time:     e.Time,
			Script:   script,
			Path:     wlData(e, psFieldPath),
			BlockID:  wlData(e, psFieldBlockID),
			MsgNum:   psAtoi(wlData(e, psFieldMsgNum)),
			MsgTotal: psAtoi(wlData(e, psFieldMsgTotal)),
			TrueLen:  trueLen,
			// 采集侧把 Level 塞进同一个 map（见 runWinEventQuery 的 _emitps）。
			// Warning 表示这条记录是 Windows 内置的可疑脚本判定写下的——那条通道
			// 在没开 ScriptBlockLogging 的机器上也有内容。
			Warning: strings.TrimSpace(wlData(e, psFieldLevel)) == strconv.Itoa(psLevelWarning),
		})
	}
	if truncated > 0 {
		shared.SourceFor(model.DimLogAudit, "Windows 事件日志").HitLimit(
			"PowerShell 脚本块正文", truncated, "部分事件仅检查了正文前 "+strconv.Itoa(psScriptTextLimit)+" 个字符")
	}
	return psScriptBlockEvidenceItems(blocks, true)
}

// psAtoi 宽松地把字段转成整数，非数字或空串返回 0。
// 这几个字段（MessageNumber/MessageTotal/_len）缺失时判定侧都有对应的退路，
// 所以解析失败按 0 处理，不必区分「没有这个字段」和「值是 0」。
func psAtoi(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0
	}
	return n
}
