package host

import (
	"net"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

// parseDarwinScutilDNS 从 `scutil --dns` 输出提取去重后的 DNS 服务器 IP 列表。
func parseDarwinScutilDNS(out string) []string {
	seen := make(map[string]bool)
	var ips []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "nameserver[") {
			continue
		}
		_, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		ip := strings.TrimSpace(val)
		if i := strings.IndexByte(ip, '%'); i >= 0 {
			ip = ip[:i]
		}
		if net.ParseIP(ip) != nil && !seen[ip] {
			seen[ip] = true
			ips = append(ips, ip)
		}
	}
	return ips
}

// parseDarwinARP 解析 `arp -an` 输出（格式：`? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ...`）。
func parseDarwinARP(out string) []model.NetReconItem {
	var items []model.NetReconItem
	seen := make(map[string]bool)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lp := strings.IndexByte(line, '(')
		rp := strings.IndexByte(line, ')')
		if lp < 0 || rp <= lp+1 {
			continue
		}
		ip := strings.TrimSpace(line[lp+1 : rp])
		if net.ParseIP(ip) == nil || seen[ip] {
			continue
		}
		seen[ip] = true
		rest := strings.TrimSpace(line[rp+1:])
		fields := strings.Fields(rest)
		mac, iface := "", ""
		for i := 0; i+1 < len(fields); i++ {
			switch fields[i] {
			case "at":
				if fields[i+1] != "(incomplete)" {
					mac = fields[i+1]
				}
			case "on":
				iface = fields[i+1]
			}
		}
		detail := "ARP 邻居"
		if mac != "" {
			detail = "MAC=" + mac
		}
		if iface != "" {
			detail += " 接口=" + iface
		}
		items = append(items, model.NetReconItem{
			Kind:      "ARP",
			Value:     ip,
			Detail:    detail,
			RiskLevel: model.RiskInfo,
		})
	}
	return items
}

// parseDarwinLsofListen 解析 `lsof -nP -iTCP -sTCP:LISTEN` 输出。
func parseDarwinLsofListen(out string) []model.NetReconItem {
	var items []model.NetReconItem
	seen := make(map[string]bool)
	for i, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || (i == 0 && strings.HasPrefix(line, "COMMAND")) {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		procName := fields[0]
		pid := fields[1]
		user := fields[2]
		addrField := ""
		for idx := len(fields) - 1; idx >= 7; idx-- {
			if fields[idx] == "(LISTEN)" && idx > 0 {
				addrField = fields[idx-1]
				break
			}
		}
		if addrField == "" {
			addrField = fields[len(fields)-1]
		}
		key := procName + "|" + pid + "|" + addrField
		if seen[key] {
			continue
		}
		seen[key] = true
		it := model.NetReconItem{
			Kind:      "Listen",
			Value:     addrField,
			Detail:    "进程=" + procName + " PID=" + pid + " 用户=" + user,
			RiskLevel: model.RiskInfo,
		}
		if strings.HasPrefix(addrField, "*:") || strings.HasPrefix(addrField, "0.0.0.0:") || strings.HasPrefix(addrField, "[::]:") {
			it.Detail += "（全网卡监听）"
		}
		items = append(items, it)
	}
	return items
}

func darwinDNSItems(ips []string, sourceDesc string) []model.NetReconItem {
	out := make([]model.NetReconItem, 0, len(ips))
	for _, ns := range ips {
		it := model.NetReconItem{Kind: "DNS", Value: ns, Detail: sourceDesc, RiskLevel: model.RiskInfo}
		if silverFoxIPs[ns] {
			it.RiskLevel = model.RiskHigh
			it.RiskReasons = []string{"⚠ DNS 服务器指向已知银狐 C2 IP: " + ns}
		} else if !shared.IsPrivateOrLoopback(ns) {
			it.RiskLevel = model.RiskLow
			it.RiskReasons = []string{"DNS 指向公网地址，若本机应使用内网 DNS 需核实是否被改（T1584.002）"}
		}
		out = append(out, it)
	}
	return out
}
