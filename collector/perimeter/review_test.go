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
