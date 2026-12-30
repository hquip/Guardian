//go:build windows

package forensics

import (
	"encoding/json"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// collectAmcache 解析 Amcache.hve（程序"曾存在/曾运行"的高价值取证源）：临时 reg load 离线 hive，
// 读 InventoryApplicationFile，仅上报落在可疑目录或命中攻击工具名的条目（避免海量正常程序噪声）。
// 需管理员；hive 被占用或非管理员时静默跳过。
func collectAmcache() []model.ExecArtifactItem {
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
	data := shared.PSRunJSON(body, 90*time.Second)
	if len(data) == 0 {
		return nil
	}
	var rows []struct {
		Path string `json:"path"`
		Link string `json:"link"`
		SHA1 string `json:"sha1"`
	}
	if json.Unmarshal(shared.JSONArrayBytes(data), &rows) != nil {
		return nil
	}
	var out []model.ExecArtifactItem
	for _, r := range rows {
		if r.Path == "" {
			continue
		}
		lp := strings.ToLower(r.Path)
		hit, isTool := shared.MatchAny(lp, execSuspectNames)
		susp := AmcacheSuspicious(r.Path)
		if !isTool && !susp {
			continue // 正常路径程序不入库，避免噪声
		}
		base := r.Path
		if i := strings.LastIndexAny(r.Path, `\/`); i >= 0 {
			base = r.Path[i+1:]
		}
		it := model.ExecArtifactItem{Source: "Amcache", Name: base, Detail: "Amcache 记录: " + r.Path, Time: r.Link, RiskLevel: model.RiskLow}
		it.RiskReasons = []string{"可疑目录下程序的存在/执行痕迹（Amcache）"}
		if isTool {
			it.RiskLevel = model.RiskMedium
			it.RiskReasons = []string{"Amcache 记录到攻击/红队工具: " + hit}
		}
		if r.SHA1 != "" {
			it.Detail += "  SHA1=" + strings.TrimPrefix(r.SHA1, "0000")
		}
		out = append(out, it)
	}
	return out
}
