//go:build windows

package forensics

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
	"guardian/rules"
)

const (
	winExtLogsPerEvent      = 250
	winExtSysmonProcessMax  = 1000
	winExtNTLMRawLimit      = 5000
	winExtNTLMSuccessFilter = "Data[@Name='Status']='0x0' or Data[@Name='Status']='0x00000000'"
)

type winExtLogFilter struct {
	system, eventData string
}

var winExtLogQueries = []struct {
	channel string
	filters []winExtLogFilter
}{
	{"Security", append([]winExtLogFilter{
		{"EventID=4624", "Data[@Name='LogonType']='3'"},
		{"EventID=4624", "Data[@Name='LogonType']='9'"},
		{"EventID=4769", "Data[@Name='TicketEncryptionType']='0x17'"},
		{"EventID=4769", "Data[@Name='TicketEncryptionType']!='0x17'"},
		{"EventID=4776", winExtNTLMSuccessFilter},
		{"EventID=4776", "Data[@Name='Status']!='0x0' and Data[@Name='Status']!='0x00000000'"},
	}, winExtIDFilters(4768, 4771)...)},
	{winExtLSM, winExtIDFilters(21, 22, 23, 24, 25)},
	{winExtRCM, winExtIDFilters(1149)},
	{winExtRDP, winExtIDFilters(1024)},
	{winExtWinRM, winExtIDFilters(6, 91, 169)},
	{winExtSysmon, winExtIDFilters(1, 3, 7, 8, 10, 11, 12, 13, 14, 15, 19, 20, 21, 22)},
	{winExtDefender, winExtIDFilters(1116, 1117, 5001, 5007)},
	{winExtTasks, winExtIDFilters(rules.SigmaTaskSchedulerEventIDs()...)},
	{winExtWMI, winExtIDFilters(5857, 5858, 5859, 5860, 5861)},
	{"Application", []winExtLogFilter{
		{"Provider[@Name='MsiInstaller'] and EventID=1033", ""}, {"Provider[@Name='MsiInstaller'] and EventID=1034", ""},
		{"Provider[@Name='MsiInstaller'] and EventID=1040", ""}, {"Provider[@Name='MsiInstaller'] and EventID=1042", ""},
		{"Provider[@Name='Application Error'] and EventID=1000", ""}, {"Provider[@Name='Windows Error Reporting'] and EventID=1001", ""},
		{"Provider[@Name='Application Hang'] and EventID=1002", ""},
	}},
	{winExtCI, winExtIDFilters(3004, 3033, 3034, 3076, 3077)},
}

func winExtIDFilters(ids ...int) []winExtLogFilter {
	out := make([]winExtLogFilter, 0, len(ids))
	for _, id := range ids {
		out = append(out, winExtLogFilter{system: fmt.Sprintf("EventID=%d", id)})
	}
	return out
}

func CollectExtendedWinEventLogs(days int) []model.EventLogItem {
	return collectExtendedWinEventLogs(days, nil)
}

func collectExtendedWinEventLogs(days int, observe rules.SigmaObserver) []model.EventLogItem {
	days = shared.EffectiveDays(days, 0)
	scope := shared.SourceFor(model.DimLogAudit, "扩展事件日志")
	names, script := winExtEventQuery(days)
	var events []winExtEvent
	for _, result := range shared.ReadWinExtSources[winExtEvent](scope, names, script, 100*time.Second) {
		shared.RecordWinExtSource(scope, result)
		events = append(events, result.Rows...)
		if observe != nil {
			for _, e := range result.Rows {
				observe(sigmaWindowsEvent(e.Channel, e.Time, e.Msg, e.Provider, e.ID, e.RecordID, e.Data))
			}
		}
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].Time > events[j].Time })
	return scoreWinExtEvents(events)
}

func winExtEventQuery(days int) ([]string, string) {
	var names []string
	var body strings.Builder
	fmt.Fprintf(&body, "$ntlmScanMax=%d\n", winExtNTLMRawLimit)
	body.WriteString(`
$channels=@(
`)
	for _, q := range winExtLogQueries {
		names = append(names, q.channel)
		fmt.Fprintf(&body, " @{Name='%s'; Filters=@(", q.channel)
		for i, filter := range q.filters {
			if i > 0 {
				body.WriteByte(',')
			}
			system := filter.system
			if days > 0 {
				system += fmt.Sprintf(" and TimeCreated[timediff(@SystemTime) <= %d]", int64(days)*86400000)
			}
			xpath := "*[System[" + system + "]"
			if filter.eventData != "" {
				xpath += " and EventData[" + filter.eventData + "]"
			}
			limit := winExtLogsPerEvent
			if q.channel == winExtSysmon && filter.system == "EventID=1" {
				limit = winExtSysmonProcessMax
			}
			fmt.Fprintf(&body, "@{XPath='%s]';SkipMachine=$%t;Limit=%d}", strings.ReplaceAll(xpath, "'", "''"), filter.eventData == winExtNTLMSuccessFilter, limit)
		}
		body.WriteString(")}\n")
	}
	body.WriteString(`)
$results=@(foreach($channel in $channels){
    $name=$channel.Name
    $caps=@()
    $rawCapped=$false
    $detail=''
    $state='read'
    $rows=New-Object 'System.Collections.Generic.List[object]'
    try {
        $log=Get-WinEvent -ListLog $name -ErrorAction Stop
        if(-not $log.IsEnabled){
            $state='incomplete'
            $detail='Windows channel is disabled; only retained records are available'
        }
        foreach($filter in $channel.Filters){
            try {
                $n=0
                $scanned=0
                $limit=$filter.Limit
                $capped=$false
                $scanMax=$limit
                if($filter.SkipMachine){ $scanMax=$ntlmScanMax }
                Get-WinEvent -LogName $name -FilterXPath $filter.XPath -MaxEvents ($scanMax+1) -ErrorAction Stop | ForEach-Object {
                    $scanned++
                    if($scanned -gt $scanMax){
                        $capped=$true
                        if($filter.SkipMachine){ $rawCapped=$true }
                        return
                    }
                    if($n -gt $limit){ return }
                    $e=$_
                    $d=@{}
                    $x=[xml]$e.ToXml()
                    foreach($node in $x.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data'][@Name]")){
                        $d[$node.GetAttribute('Name')]=$node.InnerText
                    }
                    if($filter.SkipMachine -and ([string]$d['TargetUserName']).Trim().EndsWith('$')){ return }
                    $n++
                    if($n -gt $limit){ $capped=$true; return }
                    foreach($node in $x.SelectNodes("/*[local-name()='Event']/*[local-name()='UserData']//*[not(*)]")){
                        $d[$node.LocalName]=$node.InnerText
                    }
                    $msg=''
                    try { $msg=[string]$e.Message; $msg=$msg.Substring(0,[Math]::Min(500,$msg.Length)) } catch {}
                    $rows.Add([pscustomobject]@{Time=$e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss');ID=$e.Id;RecordId=$e.RecordId;Channel=$name;Provider=$e.ProviderName;Msg=$msg;Data=$d})
                }
                if($capped){ $caps+="${limit}: $($filter.XPath)" }
            } catch {
                $errState=SourceError $_
                if($errState -ne 'read'){
                    if($state -ne 'denied'){ $state=$errState }
                    $detail=$_.FullyQualifiedErrorId
                }
            }
        }
    } catch { $state=SourceError $_; $detail=$_.FullyQualifiedErrorId }
    if($caps.Count -gt 0 -and $state -eq 'read'){
        $state='incomplete'
        $detail="达到事件查询上限："+($caps -join '; ')
        if($rawCapped){ $detail+="；NTLM 成功事件最多筛查 $ntlmScanMax 条原始记录" }
    }
    [pscustomobject]@{Source=$name;State=$state;Detail=$detail;Rows=$rows.ToArray()}
})
$json=ConvertTo-Json -InputObject $results -Depth 6 -Compress
`)
	return names, body.String()
}
