//go:build windows

package host

import (
	"encoding/json"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectHardeningWin Windows 加固基线审计（对标 Lynis）：Defender / 防火墙 / RDP NLA /
// LSA Protection(RunAsPPL) / SMBv1 / PowerShell ScriptBlock 日志 / Guest / UAC 等，产出整改建议。
func CollectHardeningWin() []model.PersistenceItem {
	body := `$ErrorActionPreference='SilentlyContinue'
$out=New-Object System.Collections.ArrayList
function add($n,$bad,$d){ [void]$out.Add(@{name=[string]$n; bad=[bool]$bad; detail=[string]$d}) }
$mp=Get-MpComputerStatus
if($mp){ add 'Defender 实时保护' (-not $mp.RealTimeProtectionEnabled) ('RealTimeProtectionEnabled='+$mp.RealTimeProtectionEnabled)
 add 'Defender 篡改保护' (-not $mp.IsTamperProtected) ('IsTamperProtected='+$mp.IsTamperProtected) }
$fw=Get-NetFirewallProfile
if($fw){ $off=($fw | Where-Object {-not $_.Enabled} | ForEach-Object Name) -join ','; add '防火墙全部启用' ([bool]$off) ('未启用的配置: '+$off) }
$nla=(Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication).UserAuthentication
add 'RDP 网络级认证(NLA)' ($nla -ne 1) ('UserAuthentication='+$nla)
$ppl=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name RunAsPPL).RunAsPPL
add 'LSA Protection(RunAsPPL,防 LSASS 转储)' ($ppl -ne 1) ('RunAsPPL='+$ppl)
$smb=(Get-SmbServerConfiguration).EnableSMB1Protocol
add 'SMBv1 已禁用' ([bool]$smb) ('EnableSMB1Protocol='+$smb)
$sb=(Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name EnableScriptBlockLogging).EnableScriptBlockLogging
add 'PowerShell ScriptBlock 日志' ($sb -ne 1) ('EnableScriptBlockLogging='+$sb)
$g=Get-LocalUser -Name 'Guest'; if($g){ add 'Guest 账号已禁用' ([bool]$g.Enabled) ('Enabled='+$g.Enabled) }
$json=$out | ConvertTo-Json -Compress -Depth 4`
	data := shared.PSRunJSON(body, 60*time.Second)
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
		case "LSA Protection(RunAsPPL,防 LSASS 转储)", "Defender 篡改保护", "SMBv1 已禁用":
			score = 28
		}
		it := shared.NewPersistItem("加固审计", r.Name, r.Detail, "hardening", "")
		out = append(out, shared.BumpPersistence(it, score, "加固项未达标，建议整改: "+r.Name))
	}
	return out
}
