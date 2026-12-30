//go:build windows

package forensics

import (
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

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
	4698: {"创建计划任务", 50, "创建计划任务（常见持久化，4698）"},
	4699: {"删除计划任务", 30, "删除计划任务（4699）"},
	4702: {"更新计划任务", 30, "更新计划任务（4702）"},
	4719: {"审计策略被更改", 60, "系统审计策略被更改（反取证，4719）"},
	7045: {"安装新服务", 55, "安装了新服务（常见后门持久化，7045）"},
}

type rawWinEvent struct {
	Time     string `json:"time"`
	ID       int    `json:"id"`
	Channel  string `json:"channel"`
	Msg      string `json:"msg"`
	Provider string `json:"provider"`
	RecordID uint64 `json:"recordId"`
	// Data 为该事件的 EventData 命名字段（语言无关），由 PowerShell 侧从事件 XML 提取。
	// 高级检测（DCSync/LSASS/RDP/管理共享/UAC 标志等）据此判定，不依赖中文/英文渲染文本。
	Data map[string]string `json:"data"`
}

// CollectEventLogs 审计 Windows 事件日志，提取攻击者高相关的关键事件并评分。
// 读取安全日志通常需要管理员权限；无权限时静默返回已能读到的部分（或空）。
func CollectEventLogs(days int) []model.EventLogItem {
	return CollectEventLogsObserved(days, nil)
}

func CollectEventLogsObserved(days int, observe rules.SigmaObserver) []model.EventLogItem {
	raw := runWinEventQuery(days, observe != nil)
	if observe != nil {
		for _, e := range raw {
			observe(sigmaWindowsEvent(e.Channel, e.Time, e.Msg, e.Provider, e.ID, e.RecordID, e.Data))
		}
	}
	return collectEventLogs(raw, func() []model.EventLogItem {
		return collectExtendedWinEventLogs(days, observe)
	}, CollectUSBHistory, CollectRecycleBin, psLoggingNotice)
}

func collectEventLogs(raw []rawWinEvent, extended, usbHistory, recycleBin func() []model.EventLogItem, loggingNotice func(int) (model.EventLogItem, bool)) []model.EventLogItem {
	byID := map[int][]rawWinEvent{}
	for _, e := range raw {
		if e.Channel == rules.SigmaWindowsPowerShellCore && e.ID == psEventScriptBlock {
			continue
		}
		byID[e.ID] = append(byID[e.ID], e)
	}

	out := []model.EventLogItem{}

	// 普通关键事件：按 ID 映射评分，每类最多保留 40 条（Get-WinEvent 已按时间倒序）。
	for id, meta := range winEventMeta {
		evts := byID[id]
		if len(evts) > 40 {
			evts = evts[:40]
		}
		for _, e := range evts {
			item := model.EventLogItem{
				Time:     e.Time,
				Channel:  e.Channel,
				EventID:  id,
				Category: meta.cat,
				Detail:   cleanWinMsg(e.Msg),
			}
			var r shared.RiskAccumulator
			score, reason := meta.score, meta.reason
			switch id {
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
	var logonCandidates []model.EventLogItem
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
	hn, _ := os.Hostname()
	host := strings.ToUpper(strings.TrimSpace(hn))
	out = append(out, wlDetectRDP(byID[4624])...)
	out = append(out, wlDetectExplicitCred(byID[4648], host)...)
	out = append(out, wlDetectSensitivePriv(byID[4672])...)
	out = append(out, wlDetectDCSync(byID[4662])...)
	out = append(out, wlDetectLSASS(wlConcat(byID[4663], byID[4656]))...)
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

	out = append(out, extended()...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].Time > out[j].Time
	})
	out = ApplyEventLogCap(out, EventLogMaxWindows)
	out = append(out, shared.RelatedWindowsLogons(out, logonCandidates)...)
	// 注册表取证产物在上面的条数上限之外追加。
	// 这类证据条目数量有限（不像事件日志能有几万条），混进去参与排序截断会被
	// 爆破日志之类的高分噪声挤掉——而「U 盘在事发时间点插过」恰恰是量最小、
	// 又最难替代的那种证据：它是数据外带的唯一物证，设备拔走后别处都查不到。
	out = append(out, usbHistory()...)
	// 回收站删除记录同理：条目数天然很少（只报命中判定的那几条），混进上面的排序
	// 会被爆破日志整批挤掉——而「哪个账号在事发时段删掉了哪个工具」是收尾动作的
	// 物证，$R 内容还在时甚至能把文件原样取回，这在别处补不回来。
	out = append(out, recycleBin()...)
	// 脚本块日志未开启的声明同样放在截断之外，理由是同一条：它只有 30 分，
	// 在一台正被爆破的机器上必然被挤掉——而「这个维度查不到东西是因为日志没开」
	// 恰恰是使用者最需要先知道的一句话，晚一步看到就已经按「没有可疑脚本」定案了。
	if n, ok := loggingNotice(len(byID[psEventScriptBlock])); ok {
		out = append(out, n)
	}
	return out
}

// runWinEventQuery 调用 PowerShell Get-WinEvent 拉取关键事件。
// 除渲染消息外，还从事件 XML 提取 EventData 命名字段（data），供语言无关的高级检测使用：
//   - 高量、模板稳定的 4624 用位置化 Properties 快速过滤网络/RDP 登录（免逐条 XML 开销）；
//   - 其余高级事件（4662/4663/5145/5136/4738… 多需高级审计策略，通常事件量很少）走 XML 命名字段。
func runWinEventQuery(days int, includeSigmaFields bool) []rawWinEvent {
	names, body := winEventQueryScript(days, includeSigmaFields)
	var events []rawWinEvent
	scope := shared.SourceFor(model.DimLogAudit, "Windows 事件日志")
	for _, result := range shared.ReadWinExtSources[rawWinEvent](scope, names, body, 120*time.Second) {
		shared.RecordWinExtSource(scope, result)
		events = append(events, result.Rows...)
	}
	return events
}

func winEventQueryScript(days int, includeSigmaFields bool) ([]string, string) {
	// fallback 传 0：事件日志默认不按时间限制，改用「最近 N 条」控制量。命令行 -days
	// 设了全局口径时才加 StartTime——把默认改成有窗口会砍掉覆盖面，那是在丢证据。
	days = shared.EffectiveDays(days, 0)
	gstart := "$gstart=$null\n" // days<=0：不按时间限制（保留原有"最近 N 条"行为）
	if days > 0 {
		gstart = fmt.Sprintf("$gstart=(Get-Date).AddDays(-%d)\n", days) // 仅按「近N天」采集
	}
	// 4104（脚本块日志）单独一套查询函数：它不在 Security/System 通道，且正文可能几十 KB，
	// 未启用 Sigma 时在 PowerShell 侧截断，控制回传 JSON 的体积。
	// _len 带回截断前的真实长度，让判定侧能如实声明「只看了前 N 字符」而不是假装看了全文。
	psFns := fmt.Sprintf(`function _qps($log,$lvl,$max){ _query @{LogName=$log; Id=%d; Level=$lvl} $max }
function _emitps($e,$lv){ $d=_nd $e; $t=[string]$d['%s']; $d['%s']=[string]$t.Length; if(-not $includeSigmaFields -and $t.Length -gt %d){ $d['%s']=$t.Substring(0,%d) }; $d['%s']=$lv; _emit $e $d $includeSigmaFields }
`, psEventScriptBlock, psFieldScriptText, psFieldTextLen, psScriptTextLimit, psFieldScriptText, psScriptTextLimit, psFieldLevel)

	// Warning 与 Verbose 分两次查、各拿各自的配额，而不是一次 Level=@(3,5)。
	// 理由：开了 ScriptBlockLogging 的机器上 Verbose 记录能有几万条，合并查询时
	// MaxEvents 会被最近的 Verbose 占满，而 Warning 那批恰恰是 Windows 自己判定可疑的，
	// 信息密度最高、量最小，绝不能被挤掉。
	names := []string{"Security", "System", psOperationalChannel}
	psChannels := []string{psOperationalChannel}
	if includeSigmaFields {
		names = append(names, rules.SigmaWindowsPowerShellCore, rules.SigmaWindowsPowerShellClassic)
		psChannels = append(psChannels, rules.SigmaWindowsPowerShellCore)
	}
	var psQueries strings.Builder
	for _, channel := range psChannels {
		fmt.Fprintf(&psQueries, "_qps '%s' %d %d | %%{ _emitps $_ '%d' }\n_qps '%s' %d %d | %%{ _emitps $_ '%d' }\n",
			channel, psLevelWarning, psMaxWarningEvents, psLevelWarning,
			channel, psLevelVerbose, psMaxVerboseEvents, psLevelVerbose)
		if includeSigmaFields {
			fmt.Fprintf(&psQueries, "_q '%s' @(%d) %d | %%{ _emit $_ (_nd $_) $true }\n", channel, rules.SigmaPowerShellModuleID, psMaxVerboseEvents)
		}
	}
	if includeSigmaFields {
		for _, id := range rules.SigmaPowerShellClassicIDs() {
			fmt.Fprintf(&psQueries, "_q '%s' @(%d) %d | %%{ _emit $_ (_nd $_) $true }\n", rules.SigmaWindowsPowerShellClassic, id, psMaxVerboseEvents)
		}
	}

	body := gstart + fmt.Sprintf("$includeSigmaFields=$%t\n", includeSigmaFields) + `
$out = New-Object System.Collections.ArrayList
$coverage=@{}
function _nd($e){
    $d=@{}
    try {
        $x=[xml]$e.ToXml()
        $nodes=$x.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data']")
        foreach($n in $nodes){ if($n.HasAttribute('Name')){ $d[$n.GetAttribute('Name')]=$n.InnerText } }
        if($e.LogName -eq 'Windows PowerShell'){
            $data=@(foreach($n in $nodes){ $n.InnerText })
            if($data.Count -gt 0){ $d['Data']=$data -join [Environment]::NewLine }
        }
    }catch{}
    return $d
}
function _emit($e,$d,$fullMessage=$false){ $m=''; try{ if($e.Message){ $m=$e.Message; if(-not $fullMessage -and $m.Length -gt 300){ $m=$m.Substring(0,300) } } }catch{}; [void]$out.Add([pscustomobject]@{ time=$e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'); id=[int]$e.Id; recordId=$e.RecordId; channel=$e.LogName; msg=$m; provider=$e.ProviderName; data=$d }) }
function _query($filter,$max){
    $name=$filter.LogName
    if(-not $coverage.ContainsKey($name)){
        $coverage[$name]=@{State='absent';Detail='没有匹配事件';Count=0;Rank=0}
    }
    $c=$coverage[$name]
    if($gstart){ $filter['StartTime']=$gstart }
    $n=0
    try {
        Get-WinEvent -FilterHashtable $filter -MaxEvents ($max+1) -ErrorAction Stop | ForEach-Object {
            $n++
            if($n -le $max){ $_ }
        }
        if($n -gt 0 -and $c.Rank -lt 1){ $c.State='read'; $c.Detail=''; $c.Rank=1 }
        if($n -gt $max -and $c.Rank -lt 2){ $c.State='incomplete'; $c.Detail="单个查询超过 $max 条"; $c.Rank=2 }
    } catch {
        $state=SourceError $_
        $rank=2
        if($state -eq 'denied' -or $state -eq 'dep'){ $rank=3 }
        if($state -eq 'absent'){ $rank=0 }
        if($state -ne 'read' -and $rank -ge $c.Rank){
            $c.State=$state; $c.Detail=$_.FullyQualifiedErrorId; $c.Rank=$rank
        }
    } finally { $c.Count += [Math]::Min($n,$max) }
}
function _q($log,$ids,$max){ _query @{LogName=$log; Id=$ids} $max }
` + psFns + psQueries.String() + `_q 'Security' @(1102,4720,4722,4723,4724,4725,4726,4728,4756,4698,4699,4702,4719) 800 | %{
    if($includeSigmaFields -or $_.Id -in @(4720,4728,4756)){ _emit $_ (_nd $_) } else { _emit $_ @{} }
}
_q 'Security' @(4732) 300 | %{ _emit $_ (_nd $_) }
_q 'Security' @(4738,4742) 300 | %{ _emit $_ (_nd $_) }
_q 'Security' @(4648) 400 | %{ _emit $_ (_nd $_) }
_q 'Security' @(4672) 500 | %{ _emit $_ (_nd $_) }
_q 'Security' @(4662) 300 | %{ _emit $_ (_nd $_) }
_q 'Security' @(4663,4656) 400 | %{ _emit $_ (_nd $_) }
_q 'Security' @(5145,5140) 500 | %{ _emit $_ (_nd $_) }
_q 'Security' @(4765,4766) 200 | %{ _emit $_ (_nd $_) }
_q 'Security' @(5136) 400 | %{ _emit $_ (_nd $_) }
_q 'Security' @(4624) 2000 | ?{ $_.Properties.Count -gt 18 -and ([string]$_.Properties[8].Value) -in '3','10' } | %{
    $d=@{}
    if($includeSigmaFields){ $d=_nd $_ }
    $d['LogonType']=[string]$_.Properties[8].Value
    $d['TargetUserName']=[string]$_.Properties[5].Value
    $d['IpAddress']=[string]$_.Properties[18].Value
    _emit $_ $d
}
_q 'Security' @(4625) 1500 | %{ _emit $_ (_nd $_) }
_q 'Security' @(4688) 500 | %{ _emit $_ (_nd $_) }
_q 'System' @(7045,104) 300 | %{ _emit $_ (_nd $_) }
$results=@(foreach($name in $coverage.Keys){
    $c=$coverage[$name]
    [pscustomobject]@{Source=$name;State=$c.State;Detail=$c.Detail;Count=$c.Count;Rows=@($out.ToArray() | Where-Object { $_.Channel -eq $name })}
})
$json = ConvertTo-Json -InputObject $results -Compress -Depth 6`

	return names, body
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
