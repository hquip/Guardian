package report

import (
	"strings"
	"testing"

	"guardian/model"
)

func TestIndustrialReport(t *testing.T) {
	for _, tc := range []struct {
		res  model.ScanResult
		want string
	}{
		{model.ScanResult{}, ""},
		{model.ScanResult{Industrial: &model.IndustrialInfo{Detected: true}}, "已读取的来源中未发现 OT/ICS 风险"},
		{model.ScanResult{Industrial: &model.IndustrialInfo{Detected: true, Findings: []model.OTFinding{{Target: "<script>", RiskLevel: model.RiskHigh}}}}, "&lt;script&gt;"},
	} {
		body, err := HTML(tc.res)
		if err != nil {
			t.Fatal(err)
		}
		if tc.want == "" {
			if strings.Contains(string(body), "OT/ICS 只读检查") {
				t.Fatal("IT report has unexpected OT section")
			}
		} else if !strings.Contains(string(body), "OT/ICS 只读检查") || !strings.Contains(string(body), tc.want) {
			t.Errorf("missing OT section or %q", tc.want)
		}
	}
}
