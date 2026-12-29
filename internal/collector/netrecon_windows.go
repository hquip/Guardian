//go:build windows

package collector

import (
	"encoding/json"
	"strings"
	"time"
)

// CollectNetRecon 采集网络现场快照：DNS 缓存 / ARP 邻居 / 监听端口。多为上下文信息项；
// DNS/ARP 命中已知银狐 C2 域名/IP 则升为高危。
func CollectNetRecon() []NetReconItem {
	body := `$ErrorActionPreference='SilentlyContinue'
$out=New-Object System.Collections.ArrayList
foreach($d in Get-DnsClientCache){ [void]$out.Add(@{kind='DNS';value=[string]$d.Entry;detail=[string]$d.Data}) }
foreach($n in (Get-NetNeighbor -AddressFamily IPv4 | Where-Object {$_.State -in 'Reachable','Stale','Permanent'})){ [void]$out.Add(@{kind='ARP';value=[string]$n.IPAddress;detail=[string]$n.LinkLayerAddress}) }
foreach($c in (Get-NetTCPConnection -State Listen)){ [void]$out.Add(@{kind='Listen';value=([string]$c.LocalAddress+':'+[string]$c.LocalPort);detail=('PID '+[string]$c.OwningProcess)}) }
$json=$out | ConvertTo-Json -Compress -Depth 3`
	data := psRunJSON(body, 45*time.Second)
	if len(data) == 0 {
		return nil
	}
	var rows []struct {
		Kind   string `json:"kind"`
		Value  string `json:"value"`
		Detail string `json:"detail"`
	}
	if json.Unmarshal(jsonArrayBytes(data), &rows) != nil {
		return nil
	}
	var out []NetReconItem
	for _, r := range rows {
		if r.Kind == "" {
			continue
		}
		it := NetReconItem{Kind: r.Kind, Value: r.Value, Detail: r.Detail, RiskLevel: RiskInfo}
		switch r.Kind {
		case "DNS":
			if d, ok := matchAny(strings.ToLower(r.Value+" "+r.Detail), silverFoxDomains); ok {
				it.RiskLevel = RiskHigh
				it.RiskReasons = []string{"⚠ DNS 缓存解析过已知银狐 C2 域名: " + d}
			}
		case "ARP":
			if silverFoxIPs[strings.TrimSpace(r.Value)] {
				it.RiskLevel = RiskHigh
				it.RiskReasons = []string{"⚠ ARP 邻居含已知银狐 C2 IP: " + r.Value}
			}
		}
		out = append(out, it)
		if len(out) >= netReconMaxItems {
			break
		}
	}
	return out
}
