//go:build linux

package collector

import "strings"

// CollectFirewallRules 审计 iptables/nftables 规则中的可疑项：端口重定向(DNAT/REDIRECT，可做流量劫持/隐蔽转发)。
func CollectFirewallRules() []PersistenceItem {
	var out []PersistenceItem
	out = append(out, auditIptables()...)
	out = append(out, auditNftables()...)
	return out
}

func auditIptables() []PersistenceItem {
	var out []PersistenceItem
	for _, bin := range []string{"iptables-save", "ip6tables-save"} {
		txt := runCmd(bin)
		if strings.TrimSpace(txt) == "" {
			continue
		}
		for _, raw := range strings.Split(txt, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ":") ||
				strings.HasPrefix(line, "*") || strings.HasPrefix(line, "COMMIT") {
				continue
			}
			low := strings.ToLower(line)
			var r riskAccumulator
			if strings.Contains(low, "-j dnat") || strings.Contains(low, "-j redirect") {
				r.add(35, "防火墙端口重定向(DNAT/REDIRECT)，核实是否流量劫持/隐蔽转发后门")
			}
			if len(r.reasons) == 0 {
				continue
			}
			out = append(out, newPersist("防火墙规则", bin, line, "iptables", r))
		}
	}
	return out
}

func auditNftables() []PersistenceItem {
	txt := runCmd("nft", "list", "ruleset")
	if strings.TrimSpace(txt) == "" {
		return nil
	}
	var out []PersistenceItem
	for _, raw := range strings.Split(txt, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		var r riskAccumulator
		if strings.Contains(low, "dnat") || strings.Contains(low, "redirect") {
			r.add(35, "nftables 端口重定向(DNAT/redirect)，核实是否流量劫持/隐蔽转发后门")
		}
		if len(r.reasons) == 0 {
			continue
		}
		out = append(out, newPersist("防火墙规则", "nftables", line, "nftables", r))
	}
	return out
}
