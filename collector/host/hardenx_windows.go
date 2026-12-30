//go:build windows

package host

import (
	"encoding/json"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectHardeningExtraWin 加固审计扩展：审计策略(进程创建 4688 + 命令行记录)、UAC 配置、
// AppLocker/应用白名单。并入「加固审计」类别。
func CollectHardeningExtraWin() []model.PersistenceItem {
	body := `$ErrorActionPreference='SilentlyContinue'
$out=New-Object System.Collections.ArrayList
function add($n,$bad,$d){ [void]$out.Add(@{name=[string]$n;bad=[bool]$bad;detail=[string]$d}) }
$lua=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA).EnableLUA
add 'UAC 已启用(EnableLUA)' ($lua -ne 1) ('EnableLUA='+$lua)
$cl=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name ProcessCreationIncludeCmdLine_Enabled).ProcessCreationIncludeCmdLine_Enabled
add '4688 命令行记录已开启' ($cl -ne 1) ('ProcessCreationIncludeCmdLine_Enabled='+$cl)
$apv=((auditpol /get /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}") -join ' ')
add '进程创建审计(4688 成功)' ($apv -notmatch 'Success|成功') ('auditpol='+$apv.Trim())
$al=[string](Get-AppLockerPolicy -Effective -Xml)
$alhas=($al -match '<FilePathRule|<FileHashRule|<FilePublisherRule')
add 'AppLocker/应用白名单已配置' (-not $alhas) ('AppLocker 规则存在='+[bool]$alhas)
$dg=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
$ci=0; if($dg){ $ci=[int]$dg.CodeIntegrityPolicyEnforcementStatus }
add 'WDAC/代码完整性策略(强制)' ($ci -lt 2) ('CodeIntegrityPolicyEnforcementStatus='+$ci+' (0=off,1=audit,2=enforced)')
$json=$out | ConvertTo-Json -Compress -Depth 4`
	data := shared.PSRunJSON(body, 75*time.Second)
	if len(data) == 0 {
		return nil
	}
	var rows []struct {
		Name   string `json:"name"`
		Bad    bool   `json:"bad"`
		Detail string `json:"detail"`
	}
	if json.Unmarshal(shared.JSONArrayBytes(data), &rows) != nil {
		return nil
	}
	var out []model.PersistenceItem
	for _, r := range rows {
		if r.Name == "" || !r.Bad {
			continue
		}
		score := 18
		switch r.Name {
		case "UAC 已启用(EnableLUA)":
			score = 35
		case "进程创建审计(4688 成功)", "4688 命令行记录已开启":
			score = 22
		}
		it := shared.NewPersistItem("加固审计", r.Name, r.Detail, "hardening", "")
		out = append(out, shared.BumpPersistence(it, score, "加固项未达标，建议整改: "+r.Name))
	}
	return out
}
