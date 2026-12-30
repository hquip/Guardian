//go:build windows

package persistence

import (
	"encoding/json"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectServicePrivEsc Windows 本地提权面：未引用服务路径(Unquoted Service Path, T1574.009)、
// AlwaysInstallElevated(任意 MSI 以 SYSTEM 安装)。并入「自启/持久化」维度。
func CollectServicePrivEsc() []model.PersistenceItem {
	body := `$ErrorActionPreference='SilentlyContinue'
$out=New-Object System.Collections.ArrayList
foreach($s in Get-WmiObject Win32_Service){
  $p=[string]$s.PathName
  if($p -and $p[0] -ne '"' -and ($p -match '\s') -and ($p -notmatch '^[A-Za-z]:\\Windows\\(System32|SysWOW64)\\')){
    [void]$out.Add(@{kind='unquoted'; name=[string]$s.Name; detail=$p; state=[string]$s.StartMode})
  }
}
$he=(Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' -Name AlwaysInstallElevated).AlwaysInstallElevated
$cu=(Get-ItemProperty 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' -Name AlwaysInstallElevated).AlwaysInstallElevated
if($he -eq 1 -and $cu -eq 1){ [void]$out.Add(@{kind='aie'; name='AlwaysInstallElevated'; detail='HKLM+HKCU 均=1'; state=''}) }
$json=$out | ConvertTo-Json -Compress -Depth 4`
	data := shared.PSRunJSON(body, 45*time.Second)
	if len(data) == 0 {
		return nil
	}
	var rows []struct {
		Kind   string `json:"kind"`
		Name   string `json:"name"`
		Detail string `json:"detail"`
		State  string `json:"state"`
	}
	if json.Unmarshal(shared.JSONArrayBytes(data), &rows) != nil {
		return nil
	}
	var out []model.PersistenceItem
	for _, r := range rows {
		switch r.Kind {
		case "unquoted":
			it := shared.NewPersistItem("服务提权", r.Name, r.Detail, "Win32_Service", r.State)
			out = append(out, shared.BumpPersistence(it, 35, "未引用服务路径(含空格未加引号)，可被同级可写目录的恶意 exe 劫持提权 T1574.009"))
		case "aie":
			it := shared.NewPersistItem("服务提权", r.Name, r.Detail, "registry", "")
			out = append(out, shared.BumpPersistence(it, 60, "AlwaysInstallElevated 双键=1：任意 MSI 以 SYSTEM 安装，本地提权"))
		}
	}
	return out
}
