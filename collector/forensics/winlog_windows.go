//go:build windows

package forensics

import (
	"fmt"
	"os"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
	"guardian/rules"
)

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
	hn, _ := os.Hostname()
	host := strings.ToUpper(strings.TrimSpace(hn))
	out, logonCandidates, scriptBlockCount := scoreWinEvents(raw, host)
	out = finalizeWinEvents(append(out, extended()...), logonCandidates, raw)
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
	if n, ok := loggingNotice(scriptBlockCount); ok {
		out = append(out, n)
	}
	return out
}

// runWinEventQuery 调用 PowerShell Get-WinEvent 拉取关键事件。
// 除渲染消息外，还从事件 XML 提取 EventData 命名字段（data），供语言无关的高级检测使用：
//   - 高量、模板稳定的 4624 用位置化 Properties 快速过滤交互/网络登录（免逐条 XML 开销）；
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
_q 'Security' @(4663,4656) 400 | %{ $d=_nd $_; if($_.Id -eq 4663){ $d['AuditTask']=[string]$_.TaskDisplayName }; _emit $_ $d }
_q 'Security' @(5145,5140) 500 | %{ _emit $_ (_nd $_) }
_q 'Security' @(4765,4766) 200 | %{ _emit $_ (_nd $_) }
_q 'Security' @(5136) 400 | %{ _emit $_ (_nd $_) }
_q 'Security' @(4624) 2000 | ?{ $_.Properties.Count -gt 18 -and ([string]$_.Properties[8].Value) -in '2','3','10','11' } | %{
    $d=@{}
    if($includeSigmaFields){ $d=_nd $_ }
    $d['LogonType']=[string]$_.Properties[8].Value
    $d['TargetUserName']=[string]$_.Properties[5].Value
    $d['TargetUserSid']=[string]$_.Properties[4].Value
    $d['TargetDomainName']=[string]$_.Properties[6].Value
    $d['TargetLogonId']=('0x{0:x}' -f [uint64]$_.Properties[7].Value)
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
