//go:build windows

package persistence

import (
	"encoding/json"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// collectWMIPersistence 检测 WMI 事件订阅持久化（无文件持久化，MITRE T1546.003）：
// __EventFilter（触发条件）+ CommandLineEventConsumer/ActiveScriptEventConsumer（执行体）+ 绑定。
func collectWMIPersistence() []model.PersistenceItem {
	scope := shared.SourceFor(model.DimPersistence, "WMI 持久化")
	const source = `root\subscription`
	body := `$ErrorActionPreference='Stop'
$out=New-Object System.Collections.ArrayList
foreach($f in Get-WmiObject -Namespace root\subscription -Class __EventFilter){ [void]$out.Add(@{kind='__EventFilter'; name=[string]$f.Name; detail=[string]$f.Query}) }
foreach($c in Get-WmiObject -Namespace root\subscription -Class CommandLineEventConsumer){ [void]$out.Add(@{kind='CommandLineEventConsumer'; name=[string]$c.Name; detail=[string]$c.CommandLineTemplate}) }
foreach($c in Get-WmiObject -Namespace root\subscription -Class ActiveScriptEventConsumer){ [void]$out.Add(@{kind='ActiveScriptEventConsumer'; name=[string]$c.Name; detail=(([string]$c.ScriptFileName)+' '+([string]$c.ScriptText))}) }
foreach($b in Get-WmiObject -Namespace root\subscription -Class __FilterToConsumerBinding){ [void]$out.Add(@{kind='__FilterToConsumerBinding'; name=(([string]$b.Filter)+' -> '+([string]$b.Consumer)); detail=''}) }
$json=ConvertTo-Json -InputObject ($out.ToArray()) -Compress -Depth 4`
	data := shared.PSRunJSON(body, 60*time.Second)
	var rows []winWMIPersistRow
	if json.Unmarshal(data, &rows) != nil || rows == nil {
		scope.Unavailable(source, "未取得有效的 WMI 订阅清单")
		return nil
	}
	scope.Read(source, len(rows), "")
	return scoreWinWMIPersistence(rows)
}

type winWMIPersistRow struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Detail string `json:"detail"`
}

func scoreWinWMIPersistence(rows []winWMIPersistRow) []model.PersistenceItem {
	var out []model.PersistenceItem
	for _, r := range rows {
		if r.Kind == "" {
			continue
		}
		it := shared.NewPersistItem("WMI 持久化", r.Kind+": "+r.Name, strings.TrimSpace(r.Detail), `root\subscription`, "")
		score, reason := 45, "WMI 事件订阅持久化（无文件，MITRE T1546.003）"
		if strings.Contains(r.Kind, "Consumer") || r.Kind == "__FilterToConsumerBinding" {
			score = 70 // 执行体/绑定更可疑
			reason = "WMI 事件消费者/绑定（无文件持久化，落地即执行命令/脚本，T1546.003）"
		}
		if (r.Kind == "__EventFilter" && strings.EqualFold(r.Name, shared.WinSCMEventFilter) &&
			strings.EqualFold(strings.Join(strings.Fields(r.Detail), " "), "select * from MSFT_SCMEventLogEvent")) ||
			(r.Kind == "__FilterToConsumerBinding" && strings.EqualFold(r.Name, shared.WinSCMEventFilterPath+" -> "+shared.WinSCMEventConsumerPath)) {
			score, reason = 15, "Windows 服务控制管理器内置事件日志订阅"
		}
		out = append(out, shared.BumpPersistence(it, score, reason))
	}
	return out
}

// collectDrivers 枚举运行中的内核驱动，仅上报可疑者：已知易受攻击驱动(BYOVD) 或 位于非标准路径。
// 不按"未签名"判定——多数合法驱动走目录签名(catalog)，Get-AuthenticodeSignature 会误判。
func collectDrivers() []model.PersistenceItem {
	scope := shared.SourceFor(model.DimPersistence, "内核驱动")
	const source = "Win32_SystemDriver"
	body := `$ErrorActionPreference='Stop'
$out=New-Object System.Collections.ArrayList
foreach($d in Get-CimInstance Win32_SystemDriver){ if($d.State -ne 'Running'){continue}; $p=[string]$d.PathName; if(-not $p){continue}; $p=$p.Trim('"'); $p=$p -replace '^\\\?\?\\',''; [void]$out.Add(@{name=[string]$d.Name; path=$p}) }
$json=ConvertTo-Json -InputObject ($out.ToArray()) -Compress -Depth 3`
	data := shared.PSRunJSON(body, 60*time.Second)
	var rows []struct {
		Name string `json:"name"`
		Path string `json:"path"`
	}
	if json.Unmarshal(data, &rows) != nil || rows == nil {
		scope.Unavailable(source, "未取得有效的运行中驱动清单")
		return nil
	}
	scope.Read(source, len(rows), "")
	var out []model.PersistenceItem
	for _, r := range rows {
		if r.Path == "" {
			continue
		}
		lp := strings.ToLower(r.Path)
		byovd := shared.MatchBYOVDDriver(r.Path)
		standard := strings.Contains(lp, `\system32\drivers\`) || strings.Contains(lp, `\systemroot\`) ||
			strings.HasPrefix(lp, `c:\windows\`) || strings.Contains(lp, `\driverstore\`)
		if byovd == "" && standard {
			continue // 标准路径的普通驱动不上报，降噪
		}
		it := shared.NewPersistItem("驱动", r.Name, r.Path, "内核驱动", "")
		if byovd != "" {
			it = shared.BumpPersistence(it, 80, "已知易受攻击/被滥用驱动(BYOVD): "+byovd+"（攻击者借此绕过杀软/提权，T1068）")
		}
		if !standard {
			it = shared.BumpPersistence(it, 35, "内核驱动位于非标准路径（合法驱动一般在 System32\\drivers；第三方模拟器/外设驱动亦可能，请结合签名/来源判断）")
		}
		out = append(out, it)
	}
	return out
}
