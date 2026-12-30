package perimeter

import (
	"fmt"
	"strings"
	"testing"

	"guardian/model"
)

func TestAWSManagedRuleMatches(t *testing.T) {
	for _, tc := range []struct {
		name, group string
		high        bool
	}{
		{"count", "\"nonTerminatingMatchingRules\":[{\"ruleId\":\"SizeRestrictions_BODY\",\"action\":\"COUNT\"}]", true},
		{"excluded", "\"excludedRules\":[{\"ruleId\":\"SizeRestrictions_BODY\",\"exclusionType\":\"EXCLUDED_AS_COUNT\"}]", true},
		{"terminating", "\"terminatingRule\":{\"ruleId\":\"SizeRestrictions_BODY\",\"action\":\"COUNT\"}", true},
		{"none", "\"terminatingRule\":null,\"nonTerminatingMatchingRules\":[],\"excludedRules\":null", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := "{\"action\":\"ALLOW\",\"terminatingRuleId\":\"Default_Action\",\"httpRequest\":{\"clientIp\":\"203.0.113.1\"},\"ruleGroupList\":[{\"ruleGroupId\":\"example\"," + tc.group + "}]}"
			path := writeLog(t, t.TempDir(), "aws.json", body)
			var high bool
			for _, e := range CollectPerimeter(path, 0) {
				high = high || e.Channel == WAF && e.RiskLevel == model.RiskHigh
			}
			if high != tc.high {
				t.Fatalf("high = %v, want %v", high, tc.high)
			}
		})
	}
}

func TestAWSChallengeMatches(t *testing.T) {
	for _, tc := range []struct {
		action, rule string
		high         bool
	}{
		{"CAPTCHA", "regex-sql-injection", true},
		{"CHALLENGE", "regex-path-traversal", true},
		{"CAPTCHA", "captcha-rule", false},
		{"CHALLENGE", "", false},
	} {
		t.Run(tc.action+"/"+tc.rule, func(t *testing.T) {
			body := fmt.Sprintf(`{"action":"ALLOW","terminatingRuleId":"Default_Action","httpRequest":{"clientIp":"203.0.113.1"},"nonTerminatingMatchingRules":[{"ruleId":%q,"action":%q,"ruleMatchDetails":[]}]}`, tc.rule, tc.action)
			path := writeLog(t, t.TempDir(), "aws.json", body)
			var high bool
			for _, e := range CollectPerimeter(path, 0) {
				high = high || e.Category == "WAF 命中攻击但未拦截" && e.RiskLevel == model.RiskHigh
			}
			if high != tc.high {
				t.Fatalf("high = %v, want %v", high, tc.high)
			}
		})
	}
}

func TestAWSManagedSQLiBurst(t *testing.T) {
	for _, tc := range []struct {
		rule  string
		count int
		burst bool
	}{
		{"SQLi_BODY", 5, true},
		{"SQLi_BODY", 4, false},
		{"SQLike_BODY", 5, false},
		{"", 5, false},
	} {
		var body strings.Builder
		for i := 0; i < tc.count; i++ {
			fmt.Fprintf(&body, "{\"timestamp\":\"2026-01-02T15:04:%02dZ\",\"action\":\"BLOCK\",\"terminatingRuleId\":\"AWSManagedRulesSQLiRuleSet\",\"httpRequest\":{\"clientIp\":\"203.0.113.1\"},\"ruleGroupList\":[{\"terminatingRule\":{\"ruleId\":%q,\"action\":\"BLOCK\"}}]}\n", i, tc.rule)
		}
		path := writeLog(t, t.TempDir(), "aws.jsonl", body.String())
		var burst bool
		for _, e := range CollectPerimeter(path, 0) {
			burst = burst || e.Category == "WAF 高频拦截高危攻击" && e.RiskLevel == model.RiskMedium
		}
		if burst != tc.burst {
			t.Errorf("%q (%d records): burst = %v, want %v", tc.rule, tc.count, burst, tc.burst)
		}
	}
}

func TestProductLogShapes(t *testing.T) {
	dir := t.TempDir()
	writeLog(t, dir, "openvpn.log", strings.Repeat(
		"2026-12-30 17:25:22 us=831632 127.0.0.1:55880 TLS Auth Error: Auth Username/Password verification failed for peer\n", 15))
	writeLog(t, dir, "modsecurity.jsonl",
		"{\"transaction\":{\"time\":\"30/Dec/2026:17:24:51.988408 +0000\",\"remote_address\":\"127.0.0.1\"},"+
			"\"audit_data\":{\"messages\":[\"Warning. SQL Injection detection canary\"],\"producer\":\"ModSecurity for Apache/2.9.5\",\"engine_mode\":\"DETECTION_ONLY\"}}\n"+
			"{\"transaction\":{\"time\":\"30/Dec/2026:17:24:51.988408 +0000\",\"remote_address\":\"127.0.0.1\"},"+
			"\"audit_data\":{\"messages\":[],\"producer\":\"ModSecurity for Apache/2.9.5\",\"engine_mode\":\"DETECTION_ONLY\"}}")
	writeLog(t, dir, "aws.jsonl", "{\"action\":\"ALLOW\",\"terminatingRuleId\":\"Default_Action\",\"httpRequest\":{\"clientIp\":\"203.0.113.2\"},"+
		"\"nonTerminatingMatchingRules\":[{\"ruleId\":\"captcha-rule\",\"action\":\"CAPTCHA\",\"ruleMatchDetails\":[],\"captchaResponse\":{\"responseCode\":0}}]}")
	var netfilter strings.Builder
	for port := 18000; port < 18020; port++ {
		fmt.Fprintf(&netfilter, "2026-12-30T17:26:29,741280+00:00 [UFW BLOCK] IN=lo OUT= SRC=127.0.0.1 DST=127.0.0.1 DPT=%d\n", port)
	}
	writeLog(t, dir, "netfilter.log", netfilter.String())
	pan := make([]string, 36)
	pan[0], pan[3], pan[6], pan[7], pan[8], pan[30], pan[34] = "1", "THREAT", "2026/12/30 17:26:29", "203.0.113.2", "10.0.0.1", "alert", "high"
	writeLog(t, dir, "panos.log", "Dec 30 17:26:29 "+strings.Join(pan, ",")+",Some-Header:\"example.test, another.test\";,\n")
	global := make([]string, 30)
	global[0], global[3], global[6], global[8], global[9], global[12], global[28] = "1", "GLOBALPROTECT", "2026-12-30T17:26:29Z", "gateway-tunnel-latency", "tunnel", "same-user", "success"
	global[15] = "10.3.3.3"
	latencyV4 := "Dec 30 17:26:29 " + strings.Join(global, ",")
	global[15], global[16] = "", "fc00::1234"
	writeLog(t, dir, "globalprotect.log", latencyV4+"\nDec 30 17:26:29 "+strings.Join(global, ","))
	want := map[string]int{"认证爆破": 1, "WAF 命中攻击但未拦截": 1, "防火墙端口扫描": 1, "防火墙高危威胁告警": 1}
	got := map[string]int{}
	var vpnRecords int
	for _, e := range CollectPerimeter(dir, 0) {
		if strings.Contains(e.Detail, "same-user") && e.Channel == VPN && e.Time != "" {
			vpnRecords++
		}
		if e.RiskLevel == model.RiskHigh {
			got[e.Category]++
		}
	}
	if vpnRecords != 2 {
		t.Errorf("normalized %d GlobalProtect latency records, want 2", vpnRecords)
	}
	for category, count := range got {
		if want[category] != count {
			t.Errorf("High %s = %d, want %d", category, count, want[category])
		}
		delete(want, category)
	}
	if len(want) != 0 {
		t.Fatalf("missing High events: %v; got %v", want, got)
	}
}

func TestQuotedPANOSText(t *testing.T) {
	row := make([]string, 36)
	row[0], row[6], row[7], row[8] = "\"1\"", "\"2026/12/30 17:26:29\"", "\"203.0.113.2\"", "\"10.0.0.1\""
	for _, tc := range []struct{ ext, kind, action, port, severity, want string }{
		{".log", "THREAT", "alert", "443", "high", "防火墙高危威胁告警"},
		{".txt", "TRAFFIC", "allow", "3389", "", "公网入站访问高风险管理端口"},
		{".log", "TRAFFIC", "allow", "443", "", ""},
		{".txt", "UNKNOWN", "allow", "3389", "", ""},
	} {
		t.Run(tc.kind+"/"+tc.port, func(t *testing.T) {
			row[3], row[25], row[30], row[34] = fmt.Sprintf("%q", tc.kind), tc.port, tc.action, tc.severity
			path := writeLog(t, t.TempDir(), "panos"+tc.ext, strings.Join(row, ","))
			out := CollectPerimeter(path, 0)
			if tc.kind == "UNKNOWN" {
				if len(out) != 0 {
					t.Fatalf("unexpected events for unknown record type: %+v", out)
				}
				return
			}
			var found bool
			for _, e := range out {
				found = found || e.Category == tc.want
				if tc.want == "" && e.RiskLevel == model.RiskHigh {
					t.Fatalf("unexpected High for benign traffic: %+v", e)
				}
			}
			if len(out) == 0 || tc.want != "" && !found {
				t.Fatalf("missing parsed record or category %q: %+v", tc.want, out)
			}
		})
	}
}

func TestCEFReceiptTime(t *testing.T) {
	for rt, want := range map[string]string{"Jan 02 2026 15:04:05": "2026-01-02T15:04:05Z", "not a timestamp": "2026-01-03T08:09:10Z"} {
		path := writeLog(t, t.TempDir(), "cef.log", "<165>1 2026-01-03T08:09:10Z host waf - - - CEF:0|Example|WAF|1|1|Attack matched|8|act=log src=203.0.113.2 rt="+rt)
		out := CollectPerimeter(path, 0)
		if len(out) != 1 || out[0].Time != want {
			t.Errorf("rt=%q: want timestamp %q, got %+v", rt, want, out)
		}
	}
}

func TestVPNSyslogHeaderIP(t *testing.T) {
	for _, prefix := range []string{"Jan 02 15:04:05 192.0.2.1 openvpn[456]: ", "<166>1 2026-01-02T15:04:05Z 192.0.2.1 openvpn 456 - - "} {
		path := writeLog(t, t.TempDir(), "openvpn.log", prefix+"203.0.113.2:12000 Peer Connection Initiated")
		out := CollectPerimeter(path, 0)
		if len(out) != 1 {
			t.Fatalf("got %+v", out)
		}
		ip, _, _ := EventIdentity(out[0])
		if ip.String() != "203.0.113.2" {
			t.Errorf("%s: client IP = %v", prefix, ip)
		}
	}
}

func TestOpenVPNNativePeer(t *testing.T) {
	for endpoint, want := range map[string]string{
		"203.0.113.2:12000 ":   "203.0.113.2",
		"[2001:db8::9]:12000 ": "2001:db8::9",
		"":                     "",
	} {
		line := "2026-01-02 15:04:05 " + endpoint + "TLS: Auth Username/Password verification failed for peer"
		path := writeLog(t, t.TempDir(), "openvpn.log", strings.Repeat(line+"\n", 15))
		var found bool
		for _, e := range CollectPerimeter(path, 0) {
			ip, _, _ := EventIdentity(e)
			if want == "" {
				if ip.IsValid() {
					t.Errorf("unexpected IP without a peer: %v", ip)
				}
			} else if ip.String() != want {
				t.Errorf("peer IP = %v, want %s", ip, want)
			}
			found = found || e.Category == "认证爆破" && e.RiskLevel == model.RiskHigh
		}
		if want != "" && !found {
			t.Errorf("missing High brute-force finding for %s", endpoint)
		}
	}
}

func TestFirewallExpiredSessions(t *testing.T) {
	for _, action := range []string{"close", "timeout"} {
		path := writeLog(t, t.TempDir(), "fortigate.log",
			"product=FortiGate type=traffic action="+action+" srcip=10.0.0.2 dstip=203.0.113.9 dstport=4444 sentbyte=120000000 duration=30\n"+
				"product=FortiGate type=traffic action="+action+" srcip=203.0.113.9 dstip=10.0.0.2 dstport=3389 sentbyte=128 duration=30")
		want := map[string]bool{"出站访问可疑端口": true, "防火墙大流量出站": true, "公网入站访问高风险管理端口": true}
		for _, e := range CollectPerimeter(path, 0) {
			delete(want, e.Category)
		}
		if len(want) != 0 {
			t.Errorf("%s: missing %v", action, want)
		}
	}
}

func TestTeleportRemoteEndpoint(t *testing.T) {
	for field, want := range map[string]string{
		"\"addr.remote\":\"203.0.113.2:44300\"":         "203.0.113.2",
		"\"addr\":{\"remote\":\"[2001:db8::9]:44300\"}": "2001:db8::9",
		"\"addr.remote\":\"203.0.113.3\"":               "203.0.113.3",
	} {
		path := writeLog(t, t.TempDir(), "teleport.json", "{\"event\":\"session.start\",\"user\":\"operator\","+field+"}")
		out := CollectPerimeter(path, 0)
		if len(out) != 1 {
			t.Fatalf("got %+v", out)
		}
		ip, _, _ := EventIdentity(out[0])
		if ip.String() != want {
			t.Errorf("%s: client IP = %v, want %s", field, ip, want)
		}
	}
}
