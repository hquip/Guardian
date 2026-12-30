package perimeter

import (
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
