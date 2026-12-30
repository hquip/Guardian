package host

import (
	"strconv"
	"strings"

	"guardian/collector/shared"
)

type firewallChain struct {
	table, name, policy string
	rules               []string
}

func (c firewallChain) label() string {
	if c.name == "" {
		return c.table
	}
	return c.table + "/" + c.name
}

func (c firewallChain) summary() string {
	policy := c.policy
	if policy == "" || policy == "-" {
		policy = "—"
	}
	return "策略=" + policy + "; 规则=" + strconv.Itoa(len(c.rules))
}

func hasFirewallContent(body string) bool {
	for _, raw := range strings.Split(body, "\n") {
		if line := strings.TrimSpace(raw); line != "" && !strings.HasPrefix(line, "#") {
			return true
		}
	}
	return false
}

func parseIPTablesSnapshot(body string) []firewallChain {
	var out []firewallChain
	table := ""
	firstChain := 0
	var chains map[string]int
	endTable := func() {
		if table != "" && len(out) == firstChain {
			out = append(out, firewallChain{table: table})
		}
		table = ""
	}
	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "*"):
			endTable()
			table, firstChain, chains = strings.TrimSpace(line[1:]), len(out), make(map[string]int)
		case line == "COMMIT":
			endTable()
		case table != "" && strings.HasPrefix(line, ":"):
			if fields := strings.Fields(line[1:]); len(fields) >= 2 {
				if i, exists := chains[fields[0]]; exists {
					out[i].policy = fields[1]
				} else {
					chains[fields[0]] = len(out)
					out = append(out, firewallChain{table: table, name: fields[0], policy: fields[1]})
				}
			}
		case table != "" && strings.HasPrefix(line, "-A "):
			if f := strings.Fields(line); len(f) >= 3 {
				idx, ok := chains[f[1]]
				if !ok {
					idx = len(out)
					chains[f[1]] = idx
					out = append(out, firewallChain{table: table, name: f[1]})
				}
				out[idx].rules = append(out[idx].rules, line)
			}
		}
	}
	endTable()
	return out
}

func parseNFTSnapshot(body string) []firewallChain {
	var out []firewallChain
	table, chain, depth := "", -1, 0
	firstChain := 0
	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(raw)
		tokens := FirewallTokens(line)
		if len(tokens) == 0 {
			continue
		}
		switch {
		case depth == 0 && len(tokens) >= 4 && tokens[0] == "table" && tokens[3] == "{":
			table, firstChain = tokens[1]+" "+tokens[2], len(out)
		case depth == 1 && table != "" && len(tokens) >= 3 && tokens[0] == "chain" && tokens[2] == "{":
			chain = len(out)
			out = append(out, firewallChain{table: table, name: tokens[1]})
		case depth == 2 && chain >= 0 && tokens[0] != "}" && tokens[0] != "comment":
			if tokens[0] == "type" {
				for i := 0; i+1 < len(tokens); i++ {
					if tokens[i] == "policy" {
						out[chain].policy = tokens[i+1]
					}
				}
			} else {
				out[chain].rules = append(out[chain].rules, line)
			}
		}
		for _, token := range tokens {
			switch token {
			case "{":
				depth++
			case "}":
				depth--
			}
		}
		if depth <= 1 {
			chain = -1
		}
		if depth <= 0 && table != "" {
			if firstChain == len(out) {
				out = append(out, firewallChain{table: table})
			}
			table, depth = "", 0
		}
	}
	if table != "" && firstChain == len(out) {
		out = append(out, firewallChain{table: table})
	}
	return out
}

func FirewallTokens(line string) []string {
	var out []string
	start := -1
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == quote:
				quote = 0
			}
			continue
		}
		if c == ' ' || c == '\t' || c == '{' || c == '}' || c == ';' || c == '#' {
			if start >= 0 {
				out = append(out, line[start:i])
				start = -1
			}
			if c == '#' {
				return out
			}
			if c == '{' || c == '}' || c == ';' {
				out = append(out, line[i:i+1])
			}
			continue
		}
		if start == -1 {
			start = i
		}
		if c == '"' || c == '\'' {
			quote = c
		}
	}
	if start >= 0 {
		out = append(out, line[start:])
	}
	return out
}

func firewallRuleRisk(rule string, nft bool) shared.RiskAccumulator {
	var r shared.RiskAccumulator
	tokens := FirewallTokens(rule)
	var targets []string
	if nft {
		for i := 0; i < len(tokens); i++ {
			switch tokens[i] {
			case "jump", "goto", "comment", "prefix":
				i++
			case "dnat", "redirect", "masquerade", "notrack":
				targets = append(targets, tokens[i])
			}
		}
		if len(tokens) > 0 && (tokens[0] == "accept" || tokens[0] == "counter" && len(tokens) >= 6 &&
			tokens[1] == "packets" && tokens[3] == "bytes" && tokens[5] == "accept") {
			targets = append(targets, "broad accept")
		}
	} else {
		broad := true
		for i := 2; i < len(tokens); i++ {
			switch tokens[i] {
			case "-j", "--jump":
				if i+1 < len(tokens) {
					i++
					target := strings.ToLower(tokens[i])
					if target == "ct" && i+1 < len(tokens) && tokens[i+1] == "--notrack" {
						target = "notrack"
					}
					targets = append(targets, target)
				}
			case "-s", "-d", "--source", "--destination", "-p", "--protocol", "-m", "--match", "--comment":
				if i+1 >= len(tokens) {
					broad = false
					continue
				}
				arg := tokens[i+1]
				switch tokens[i] {
				case "-s", "-d", "--source", "--destination":
					broad = broad && (arg == "0.0.0.0/0" || arg == "::/0")
				case "-p", "--protocol":
					broad = broad && arg == "all"
				case "-m", "--match":
					broad = broad && arg == "comment"
				}
				i++
			default:
				broad = false
			}
		}
		if broad && len(targets) == 1 && targets[0] == "accept" {
			targets[0] = "broad accept"
		}
	}
	for _, target := range targets {
		switch target {
		case "dnat", "redirect":
			r.Add(35, "防火墙端口重定向 (DNAT/REDIRECT)，核实预期流量转发")
		case "masquerade":
			r.Add(10, "防火墙地址伪装 (MASQUERADE)，核实 NAT 用途")
		case "notrack":
			r.Add(20, "防火墙规则关闭连接跟踪 (NOTRACK)")
		case "broad accept":
			r.Add(25, "防火墙 ACCEPT 规则未限制匹配范围")
		}
	}
	return r
}
