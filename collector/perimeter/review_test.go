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
