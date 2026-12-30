package collector

import (
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
)

type firewallSnapshot struct {
	source string
	body   string
	chains []firewallChain
}

func CollectFirewallRules() []PersistenceItem {
	var out []PersistenceItem
	for _, snapshot := range collectFirewallSnapshots(shared.RunLinuxSnapshotCommand, SourceFor(DimPersistence, "防火墙规则")) {
		for _, chain := range snapshot.chains {
			name := chain.label()
			out = append(out, newPersist("防火墙规则", name, chain.summary(), snapshot.source, riskAccumulator{}))
			for _, rule := range chain.rules {
				if r := firewallRuleRisk(rule, snapshot.source == "nft list ruleset"); len(r.reasons) != 0 {
					out = append(out, newPersist("防火墙规则", name, rule, snapshot.source, r))
				}
			}
		}
	}
	return out
}

func collectFirewallSnapshots(run func(time.Duration, string, ...string) (string, SourceState, string), src SourceScope) []firewallSnapshot {
	var out []firewallSnapshot
	for _, cmd := range [][]string{{"iptables-save"}, {"ip6tables-save"}, {"nft", "list", "ruleset"}} {
		source := strings.Join(cmd, " ")
		body, state, detail := run(3*time.Second, cmd[0], cmd[1:]...)
		parse := parseIPTablesSnapshot
		if cmd[0] == "nft" {
			parse = parseNFTSnapshot
		}
		chains := parse(body)
		rules := 0
		for _, chain := range chains {
			rules += len(chain.rules)
		}
		if state == SourceRead && len(chains) == 0 && hasFirewallContent(body) {
			state, detail = SourceNoPermission, "无法读取有效的防火墙规则"
		}
		if detail == "" {
			detail = strconv.Itoa(len(chains)) + " 个表/链条目"
		}
		src.Record(source, state, rules, detail)
		if state == SourceRead || state == SourceHitLimit {
			out = append(out, firewallSnapshot{source: source, body: body, chains: chains})
		}
	}
	return out
}

func firewallNetItems(snapshots []firewallSnapshot) []NetReconItem {
	var out []NetReconItem
	for _, snapshot := range snapshots {
		if !hasFirewallContent(snapshot.body) {
			continue
		}
		var detail strings.Builder
		var r riskAccumulator
		seen := make(map[string]bool)
		for _, chain := range snapshot.chains {
			detail.WriteString(chain.label() + ": " + chain.summary() + "\n")
			for _, rule := range chain.rules {
				risk := firewallRuleRisk(rule, snapshot.source == "nft list ruleset")
				_, score, reasons := risk.result()
				if score > r.score {
					r.score = score
				}
				for _, reason := range reasons {
					if !seen[reason] {
						seen[reason] = true
						r.reasons = append(r.reasons, reason)
					}
				}
			}
		}
		detail.WriteByte('\n')
		detail.WriteString(snapshot.body)
		level, _, reasons := r.result()
		out = append(out, NetReconItem{Kind: "Firewall", Value: snapshot.source, Detail: detail.String(), RiskLevel: level, RiskReasons: reasons})
	}
	return out
}
