//go:build windows

package host

import (
	"encoding/json"
	"os/exec"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
	"guardian/oscodec"
)

// CollectIntegrityWin Windows 系统完整性：关键系统文件 Authenticode 签名校验、驱动签名+BYOVD 匹配、
// VSS 卷影副本枚举、可疑备用数据流(ADS)。并入「自启/持久化」维度。
func CollectIntegrityWin() []model.PersistenceItem {
	var out []model.PersistenceItem
	out = append(out, integritySignAndDrivers()...)
	out = append(out, integrityADS()...)
	out = append(out, integrityVSS()...)
	return out
}

func integritySignAndDrivers() []model.PersistenceItem {
	body := `$ErrorActionPreference='SilentlyContinue'
$out=New-Object System.Collections.ArrayList
$sys=$env:SystemRoot
$crit=@('explorer.exe','svchost.exe','lsass.exe','services.exe','winlogon.exe','csrss.exe','smss.exe','wininit.exe','spoolsv.exe','taskhostw.exe','dllhost.exe','conhost.exe','ctfmon.exe')
foreach($c in $crit){ $p=Join-Path "$sys\System32" $c; if(-not (Test-Path $p)){ $p=Join-Path $sys $c }; if(Test-Path $p){ $st=[string](Get-AuthenticodeSignature $p).Status; if($st -ne 'Valid'){ [void]$out.Add(@{kind='sign';name=$c;detail=('status='+$st+'; '+$p)}) } } }
foreach($d in Get-WmiObject Win32_SystemDriver){ $nm=[string]$d.Name; $p=([string]$d.PathName) -replace '^\\\?\?\\',''; if($p -and ($p -notmatch '^[A-Za-z]:')){ $p=Join-Path $sys $p }; [void]$out.Add(@{kind='drvname';name=$nm;detail=$p}); if($p -and (Test-Path $p)){ $st=[string](Get-AuthenticodeSignature $p).Status; if($st -eq 'NotSigned' -or $st -eq 'HashMismatch'){ [void]$out.Add(@{kind='drv';name=$nm;detail=('status='+$st+'; '+$p)}) } } }
$json=$out | ConvertTo-Json -Compress -Depth 4`
	data := shared.PSRunJSON(body, 120*time.Second)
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
	var out []model.PersistenceItem
	for _, r := range rows {
		switch r.Kind {
		case "sign":
			it := shared.NewPersistItem("签名异常", r.Name, "关键系统文件签名未通过: "+r.Detail, "System32", "")
			out = append(out, shared.BumpPersistence(it, 70, "关键系统文件 Authenticode 校验未通过，可能被替换/打补丁(篡改)"))
		case "drv":
			it := shared.NewPersistItem("可疑驱动", r.Name, "未签名/签名无效驱动: "+r.Detail, "drivers", "")
			out = append(out, shared.BumpPersistence(it, 55, "加载了未签名/签名无效的内核驱动"))
		case "drvname":
			if hit := shared.MatchBYOVDDriver(r.Detail); hit != "" {
				it := shared.NewPersistItem("可疑驱动", r.Name, "BYOVD: "+r.Detail, "drivers", "")
				out = append(out, shared.BumpPersistence(it, 80, "已知易受攻击/被滥用驱动(BYOVD): "+hit+"，常用于关杀软/提权"))
			}
		}
	}
	return out
}

func integrityADS() []model.PersistenceItem {
	body := `$ErrorActionPreference='SilentlyContinue'
$out=New-Object System.Collections.ArrayList
$dirs=@("$env:SystemRoot\Temp","$env:TEMP","C:\ProgramData","C:\Users\Public")
foreach($dir in $dirs){ if(Test-Path $dir){ Get-ChildItem $dir -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 3000 | ForEach-Object { Get-Item -LiteralPath $_.FullName -Stream * -ErrorAction SilentlyContinue | Where-Object { $_.Stream -ne ':$DATA' -and $_.Stream -ne 'Zone.Identifier' -and $_.Length -gt 0 } | ForEach-Object { [void]$out.Add(@{file=[string]$_.FileName; stream=[string]$_.Stream; len=[int64]$_.Length}) } } } }
$json=$out | ConvertTo-Json -Compress -Depth 4`
	data := shared.PSRunJSON(body, 120*time.Second)
	if len(data) == 0 {
		return nil
	}
	var rows []struct {
		File   string `json:"file"`
		Stream string `json:"stream"`
		Len    int64  `json:"len"`
	}
	if json.Unmarshal(shared.JSONArrayBytes(data), &rows) != nil {
		return nil
	}
	var out []model.PersistenceItem
	for _, r := range rows {
		it := shared.NewPersistItem("可疑 ADS", r.Stream, r.File+":"+r.Stream, r.File, "")
		out = append(out, shared.BumpPersistence(it, 50, "备用数据流(ADS)含数据，常被用于隐藏可执行/脚本载荷 T1564.004"))
	}
	return out
}

func integrityVSS() []model.PersistenceItem {
	o, e := exec.Command("vssadmin", "list", "shadows").CombinedOutput()
	if e != nil {
		return nil
	}
	// 同 cred_windows.go 的 cmdkey：vssadmin 在中文 Windows 上输出 GBK，不解码就拿
	// UTF-8 的「卷影副本 ID」去匹配，命中数恒为 0，卷影检查静默失效。
	s := oscodec.Console(o)
	cnt := strings.Count(s, "Shadow Copy ID") + strings.Count(s, "卷影复制 ID") + strings.Count(s, "卷影副本 ID")
	if cnt == 0 {
		return nil
	}
	it := shared.NewPersistItem("VSS 卷影", "shadow copies", "存在卷影副本", "vssadmin", "")
	return []model.PersistenceItem{shared.BumpPersistence(it, 10, "系统存在卷影副本（信息项；勒索常删除卷影，留意 vssadmin delete 痕迹）")}
}
