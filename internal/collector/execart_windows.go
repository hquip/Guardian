//go:build windows

package collector

import (
	"encoding/json"
	"strings"
	"time"
)

// amcacheSuspectDirs Amcache 里出现在这些目录的程序更可疑（落地执行/安装痕迹常见路径）。
var amcacheSuspectDirs = []string{
	`\temp\`, `\windows\temp\`, `\appdata\`, `\programdata\`, `\downloads\`,
	`\users\public\`, `\$recycle.bin\`, `\perflogs\`,
}

func amcacheSuspicious(p string) bool {
	lp := strings.ToLower(p)
	for _, d := range amcacheSuspectDirs {
		if strings.Contains(lp, d) {
			return true
		}
	}
	return false
}

// collectAmcache 解析 Amcache.hve（程序"曾存在/曾运行"的高价值取证源）：临时 reg load 离线 hive，
// 读 InventoryApplicationFile，仅上报落在可疑目录或命中攻击工具名的条目（避免海量正常程序噪声）。
// 需管理员；hive 被占用或非管理员时静默跳过。
func collectAmcache() []ExecArtifactItem {
	body := `$ErrorActionPreference='SilentlyContinue'
$hive='C:\Windows\AppCompat\Programs\Amcache.hve'
$out=New-Object System.Collections.ArrayList
$loaded=$false
if(Test-Path $hive){
  reg load 'HKLM\G_Amc' $hive *>$null
  if($?){ $loaded=$true }
  $key='HKLM:\G_Amc\Root\InventoryApplicationFile'
  if(Test-Path $key){
    foreach($i in Get-ChildItem $key){
      $p=Get-ItemProperty $i.PSPath
      if($p.LowerCaseLongPath){ [void]$out.Add(@{ path=[string]$p.LowerCaseLongPath; link=[string]$p.LinkDate; sha1=[string]$p.FileId }) }
    }
  }
}
$json=$out | ConvertTo-Json -Compress -Depth 4
if($loaded){ [gc]::Collect(); [gc]::WaitForPendingFinalizers(); reg unload 'HKLM\G_Amc' *>$null }`
	data := psRunJSON(body, 90*time.Second)
	if len(data) == 0 {
		return nil
	}
	var rows []struct {
		Path string `json:"path"`
		Link string `json:"link"`
		SHA1 string `json:"sha1"`
	}
	if json.Unmarshal(jsonArrayBytes(data), &rows) != nil {
		return nil
	}
	var out []ExecArtifactItem
	for _, r := range rows {
		if r.Path == "" {
			continue
		}
		lp := strings.ToLower(r.Path)
		hit, isTool := matchAny(lp, execSuspectNames)
		susp := amcacheSuspicious(r.Path)
		if !isTool && !susp {
			continue // 正常路径程序不入库，避免噪声
		}
		base := r.Path
		if i := strings.LastIndexAny(r.Path, `\/`); i >= 0 {
			base = r.Path[i+1:]
		}
		it := ExecArtifactItem{Source: "Amcache", Name: base, Detail: "Amcache 记录: " + r.Path, Time: r.Link, RiskLevel: RiskLow}
		it.RiskReasons = []string{"可疑目录下程序的存在/执行痕迹（Amcache）"}
		if isTool {
			it.RiskLevel = RiskMedium
			it.RiskReasons = []string{"Amcache 记录到攻击/红队工具: " + hit}
		}
		if r.SHA1 != "" {
			it.Detail += "  SHA1=" + strings.TrimPrefix(r.SHA1, "0000")
		}
		out = append(out, it)
	}
	return out
}
