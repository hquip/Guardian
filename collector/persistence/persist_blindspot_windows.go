//go:build windows

package persistence

import (
	"encoding/json"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectPersistBlindspotWin Windows 持久化盲区补全：BITS Jobs / Netsh Helper DLL / Print Monitor /
// Active Setup / Time Provider / 屏保劫持 / AppCompat Shim(.sdb) / Office Test 加载项。
// 单次 PowerShell 采集，仅上报指向非系统目录/非默认值的可疑项，降低噪声。
func CollectPersistBlindspotWin() []model.PersistenceItem {
	body := `$ErrorActionPreference='SilentlyContinue'
$out=New-Object System.Collections.ArrayList
function add($k,$n,$d){ [void]$out.Add(@{kind=[string]$k;name=[string]$n;detail=[string]$d}) }
$sys=$env:SystemRoot.ToLower()
function outsys($p){ if(-not $p){return $false}; $lp=$p.ToLower(); return -not (($lp -like "*\system32*") -or ($lp -like "*\syswow64*")) }
foreach($j in Get-BitsTransfer -AllUsers){ $n=[string]$j.NotifyCmdLine; $rn=(($j.FileList|%{[string]$_.RemoteName}) -join ';'); if($n -or ($rn -match 'http')){ add 'bits' ([string]$j.DisplayName) ('state='+$j.JobState+'; notify='+$n+'; src='+$rn) } }
$nh=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NetSh'
if($nh){ foreach($p in $nh.PSObject.Properties){ if($p.Name -notmatch '^PS'){ $dll=[string]$p.Value; $full=$dll; if($dll -notmatch '\\'){ $full="$sys\system32\$dll" }; if(outsys $full){ add 'netsh' $p.Name $full } } } }
foreach($m in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors'){ $drv=[string](Get-ItemProperty $m.PSPath -Name Driver).Driver; if($drv){ $full=$drv; if($drv -notmatch '\\'){ $full="$sys\system32\$drv" }; if(outsys $full){ add 'printmon' $m.PSChildName ('Driver='+$drv) } } }
foreach($c in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components'){ $sp=[string](Get-ItemProperty $c.PSPath -Name StubPath).StubPath; if($sp -and (outsys $sp)){ add 'activesetup' $c.PSChildName $sp } }
foreach($t in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders'){ $dll=[string](Get-ItemProperty $t.PSPath -Name DllName).DllName; if($dll -and $dll -notmatch 'w32time\.dll' -and $dll -notmatch 'vmictimeprovider\.dll'){ add 'timeprov' $t.PSChildName $dll } }
$ss=[string](Get-ItemProperty 'HKCU:\Control Panel\Desktop' -Name 'SCRNSAVE.EXE').'SCRNSAVE.EXE'
if($ss -and (outsys $ss)){ add 'scrnsave' 'SCRNSAVE.EXE' $ss }
$cs=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom'
if($cs){ foreach($p in $cs.PSObject.Properties){ if($p.Name -notmatch '^PS'){ add 'sdb' $p.Name 'Custom AppCompat Shim(.sdb)' } } }
if(Test-Path 'HKCU:\Software\Microsoft\Office test\Special\Perf'){ $v=[string](Get-ItemProperty 'HKCU:\Software\Microsoft\Office test\Special\Perf').'(default)'; add 'officetest' 'Office test\Special\Perf' $v }
foreach($e in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments'){ $pp=Join-Path $e.PSPath 'Print Processors'; if(Test-Path $pp){ foreach($x in Get-ChildItem $pp){ $drv=[string](Get-ItemProperty $x.PSPath -Name Driver).Driver; if($drv -and $drv.ToLower() -ne 'winprint.dll'){ add 'printproc' $x.PSChildName ('Driver='+$drv) } } } }
foreach($ud in Get-ChildItem 'C:\Users' -Directory){ $w=Join-Path $ud.FullName 'AppData\Roaming\Microsoft\Word\STARTUP'; if(Test-Path $w){ Get-ChildItem $w -Filter *.wll -File | %{ add 'officeaddin' $_.Name ('Word STARTUP WLL: '+$_.FullName) } }; $xl=Join-Path $ud.FullName 'AppData\Roaming\Microsoft\Excel\XLSTART'; if(Test-Path $xl){ Get-ChildItem $xl -File | %{ add 'officeaddin' $_.Name ('Excel XLSTART: '+$_.FullName) } } }
foreach($hv in @('HKCU:','HKLM:')){ foreach($app in @('Word','Excel','Outlook','PowerPoint')){ $ak="$hv\Software\Microsoft\Office\$app\Addins"; if(Test-Path $ak){ foreach($a in Get-ChildItem $ak){ $lb=(Get-ItemProperty $a.PSPath -Name LoadBehavior).LoadBehavior; add 'officeaddin' $a.PSChildName ($app+' Addin LoadBehavior='+$lb) } } } }
$json=$out | ConvertTo-Json -Compress -Depth 4`
	data := shared.PSRunJSON(body, 75*time.Second)
	if len(data) == 0 {
		return nil
	}
	var rows []struct {
		Kind   string `json:"kind"`
		Name   string `json:"name"`
		Detail string `json:"detail"`
	}
	if json.Unmarshal(shared.JSONArrayBytes(data), &rows) != nil {
		return nil
	}
	meta := map[string]struct {
		cat    string
		score  int
		reason string
	}{
		"bits":        {"BITS 持久化", 60, "BITS Job 带完成回调命令/远程源，常用于持久化与下载 T1197"},
		"netsh":       {"Netsh Helper DLL", 65, "Netsh Helper DLL 指向非系统目录，登录/netsh 触发持久化 T1546.007"},
		"printmon":    {"Print Monitor 持久化", 65, "打印监视器 Driver DLL 在非系统目录，SYSTEM 权限持久化 T1547.010"},
		"activesetup": {"Active Setup 持久化", 55, "Active Setup StubPath 指向非系统目录，每用户登录触发 T1547.014"},
		"timeprov":    {"Time Provider 持久化", 60, "W32Time 时间提供者 DLL 非默认，开机持久化 T1547.003"},
		"scrnsave":    {"屏保劫持", 45, "屏保程序指向非系统目录，空闲触发 T1546.002"},
		"sdb":         {"AppCompat Shim", 55, "自定义 Shim 数据库(.sdb)，进程注入/持久化 T1546.011"},
		"officetest":  {"Office Test 持久化", 70, "Office Test 键加载 DLL，Office 启动即执行 T1137.002"},
		"printproc":   {"Print Processor 持久化", 65, "打印处理器非默认(winprint.dll)，SYSTEM 权限持久化 T1547.010"},
		"officeaddin": {"Office 加载项", 45, "Office 加载项/启动项(WLL/XLL/COM Addin)，常见持久化面 T1137，请核对来源签名"},
	}
	var out []model.PersistenceItem
	for _, r := range rows {
		m, ok := meta[r.Kind]
		if !ok {
			continue
		}
		it := shared.NewPersistItem(m.cat, r.Name, r.Detail, "registry/BITS", "")
		out = append(out, shared.BumpPersistence(it, m.score, m.reason))
	}
	return out
}
