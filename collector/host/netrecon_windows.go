//go:build windows

package host

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectNetRecon 采集网络现场快照：DNS 缓存 / ARP 邻居 / 监听端口。多为上下文信息项；
// DNS/ARP 命中已知银狐 C2 域名/IP 则升为高危。
func CollectNetRecon() []model.NetReconItem {
	src := shared.SourceFor(model.DimNetRecon, "DNS/ARP/TCP监听")
	type netRow struct{ Value, Detail string }
	var out []model.NetReconItem
	for _, query := range []struct{ kind, source, command, row string }{
		{"DNS", "Get-DnsClientCache", "Get-DnsClientCache", "@{Value=[string]$_.Entry;Detail=[string]$_.Data}"},
		{"ARP", "Get-NetNeighbor", "Get-NetNeighbor -AddressFamily IPv4 | Where-Object {$_.State -in 'Reachable','Stale','Permanent'}", "@{Value=[string]$_.IPAddress;Detail=[string]$_.LinkLayerAddress}"},
		{"Listen", "Get-NetTCPConnection", "Get-NetTCPConnection -State Listen", "@{Value=([string]$_.LocalAddress+':'+[string]$_.LocalPort);Detail=('PID '+[string]$_.OwningProcess)}"},
	} {
		body := fmt.Sprintf(`$raw=@(%s | Select-Object -First %d)
if($raw.Count -gt %d){ $state='limit'; $detail='网络对象数量达到上限' }
$rows=@($raw | Select-Object -First %d | ForEach-Object { %s })
`, query.command, netReconMaxItems+1, netReconMaxItems, netReconMaxItems, query.row)
		result, _ := runWinEvidencePS[netRow](src, query.source, body, 15*time.Second)
		for _, r := range result.Rows {
			it := model.NetReconItem{Kind: query.kind, Value: r.Value, Detail: r.Detail, RiskLevel: model.RiskInfo}
			switch query.kind {
			case "DNS":
				if d, ok := shared.MatchAny(strings.ToLower(r.Value+" "+r.Detail), silverFoxDomains); ok {
					winNetRisk(&it, model.RiskHigh, "⚠ DNS 缓存解析过已知银狐 C2 域名: "+d)
				}
			case "ARP":
				if silverFoxIPs[strings.TrimSpace(r.Value)] {
					winNetRisk(&it, model.RiskHigh, "⚠ ARP 邻居含已知银狐 C2 IP: "+r.Value)
				}
			}
			out = append(out, it)
		}
	}
	out = append(out, collectWinUDPAndRoutesAndSMB()...)
	sort.SliceStable(out, func(i, j int) bool { return shared.RiskRank(out[i].RiskLevel) > shared.RiskRank(out[j].RiskLevel) })
	return out
}
