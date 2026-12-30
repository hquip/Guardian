package host

import (
	"strings"
	"testing"

	"guardian/model"
)

func TestProcRouteSnapshots(t *testing.T) {
	v4 := "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\neth0 00000000 0102A8C0 0003 0 0 10 00000000 0 0 0\neth1 00DCF8CE 00000000 0001 0 0 0 00FFFFFF 0 0 0\neth2 00000000 00000000 0001 0 0 0 F0FFF0FF\n"
	routes := parseProcNetRoute(v4)
	if len(routes) != 2 || routes[0].destination.String() != "0.0.0.0/0" || routes[0].gateway.String() != "192.168.2.1" || routes[0].metric != 10 || routes[1].destination.String() != "206.248.220.0/24" {
		t.Fatalf("IPv4: %+v", routes)
	}
	if got := routeNetItem(routes[0]); got.RiskLevel != model.RiskInfo || !strings.Contains(got.Detail, "默认路由") {
		t.Fatalf("default: %+v", got)
	}
	routes = parseProcNetRoute(strings.ReplaceAll(v4, "00DCF8CE", "00DCEECE"))
	if got := routeNetItem(routes[1]); got.RiskLevel != model.RiskHigh || !strings.Contains(got.RiskReasons[0], "206.238.220.215") {
		t.Fatalf("IOC route: %+v", got)
	}
	v6 := "20010db8000100000000000000000001 40 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000020 00000000 00000000 00000003 eth0"
	v6routes := parseProcNetIPv6Route(v6 + "\n" + strings.Replace(v6, " 40 ", " 81 ", 1) + "\nbad")
	if len(v6routes) != 1 || v6routes[0].destination.String() != "2001:db8:1::/64" || v6routes[0].gateway.String() != "fe80::1" || v6routes[0].metric != 32 {
		t.Fatalf("IPv6: %+v", v6routes)
	}
	if len(parseProcNetRoute(""))+len(parseProcNetIPv6Route("")) != 0 {
		t.Fatal("empty routes")
	}
}

func TestFirewallSnapshots(t *testing.T) {
	ipt := "# generated\n*filter\n:INPUT DROP [0:0]\n:custom - [0:0]\n-A INPUT -j ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A custom -j ACCEPT -m comment --comment \"a jump to -j REDIRECT\"\nCOMMIT\n*raw\n-A PREROUTING -j CT --notrack\nCOMMIT\n*empty\nCOMMIT"
	chains := parseIPTablesSnapshot(ipt)
	if len(chains) != 4 || chains[0].policy != "DROP" || len(chains[0].rules) != 2 || chains[2].label() != "raw/PREROUTING" || chains[3].label() != "empty" {
		t.Fatalf("iptables: %+v", chains)
	}
	nft := "table inet filter {\n set ports {\n type inet_service\n elements = { 22, 443 }\n }\n chain input {\n type filter hook input priority filter; policy drop;\n tcp dport @ports accept\n counter packets 5 bytes 70 accept comment \"literal } dnat\"\n }\n chain empty {\n }\n}\ntable ip nat {\n chain postrouting {\n type nat hook postrouting priority srcnat; policy accept;\n oifname \"eth0\" masquerade\n }\n}"
	chains = parseNFTSnapshot(nft)
	if len(chains) != 3 || chains[0].policy != "drop" || len(chains[0].rules) != 2 || chains[2].label() != "ip nat/postrouting" || len(chains[2].rules) != 1 {
		t.Fatalf("nftables: %+v", chains)
	}
	if len(parseNFTSnapshot("# empty")) != 0 || len(parseIPTablesSnapshot(":bad\n-A INPUT -j ACCEPT")) != 0 {
		t.Fatal("empty or malformed firewall input yielded rules")
	}
	for _, tc := range []struct {
		rule, want string
		nft        bool
	}{
		{"-A A -j DNAT --to-destination 192.0.2.3", "DNAT", false},
		{"-A A -j CT --notrack", "NOTRACK", false},
		{"-A A -s 0.0.0.0/0 -j ACCEPT", "ACCEPT", false},
		{"-A A -p tcp --dport 22 -j ACCEPT", "", false},
		{"-A A -m comment --comment \"-j REDIRECT\" -j DROP", "", false},
		{"tcp dport 22 redirect to :2222", "REDIRECT", true},
		{"tcp dport 22 log redirect to :2222", "REDIRECT", true},
		{"log prefix \"redirect to :2222\" dnat to 192.0.2.3", "DNAT", true},
		{"log prefix \"dnat to 192.0.2.3\" accept", "", true},
		{"oifname \"eth0\" masquerade", "MASQUERADE", true},
		{"counter packets 0 bytes 0 accept", "ACCEPT", true},
		{"ip daddr 192.0.2.3 accept", "", true},
		{"jump redirect", "", true},
		{"tcp dport 22 accept comment \"dnat\" ", "", true},
	} {
		r := firewallRuleRisk(tc.rule, tc.nft)
		got := strings.Join(r.Reasons, " ")
		if (tc.want == "" && got != "") || !strings.Contains(got, tc.want) {
			t.Errorf("rule %q: %q, want %q", tc.rule, got, tc.want)
		}
	}
}

func TestProcNetIPv6SourceSpecificDefault(t *testing.T) {
	route := "00000000000000000000000000000000 00 20010db8000100000000000000000001 40 fe800000000000000000000000000001 00000020 00000000 00000000 00000003 eth0"
	routes := parseProcNetIPv6Route(route + "\n" + strings.Replace(route, " 40 ", " 00 ", 1) + "\n" + strings.Replace(route, " 40 ", " 81 ", 1))
	if len(routes) != 2 || routes[0].source.String() != "2001:db8:1::/64" || routes[1].source.IsValid() {
		t.Fatalf("routes: %+v", routes)
	}
	if got := routeNetItem(routes[0]); !strings.Contains(got.Detail, "from 2001:db8:1::/64") || strings.Contains(got.Detail, "默认路由") {
		t.Fatalf("source-specific route: %+v", got)
	}
	if got := routeNetItem(routes[1]); !strings.Contains(got.Detail, "默认路由") {
		t.Fatalf("global default: %+v", got)
	}
}

func TestOpenFileIndicators(t *testing.T) {
	for _, path := range []string{"/path/file (deleted)", "/tmp/script", "/var/tmp/file", "/dev/shm/obj", "memfd:x", "/memfd:x (deleted)", "/etc/shadow", "/etc/passwd", "/etc/sudoers", "/etc/ssh/config", "/root/.ssh/config"} {
		if reason, _ := openFileRisk(path); reason == "" {
			t.Errorf("%s: not classified", path)
		}
	}
	for _, path := range []string{"", "/tmpother/file", "socket:[1234]", "pipe:[1234]", "/usr/bin/foo"} {
		if reason, _ := openFileRisk(path); reason != "" {
			t.Errorf("%s: %q", path, reason)
		}
	}
}
