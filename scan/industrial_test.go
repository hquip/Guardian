package scan

import (
	"testing"

	"guardian/model"
)

func TestResummarizeIncludesOTFindings(t *testing.T) {
	res := model.ScanResult{
		Industrial: &model.IndustrialInfo{Detected: true, Findings: []model.OTFinding{
			{RiskLevel: model.RiskHigh}, {RiskLevel: model.RiskMedium}, {RiskLevel: model.RiskLow},
		}},
		Processes: []model.ProcessInfo{{RiskLevel: model.RiskHigh}},
	}
	Resummarize(&res)
	if s := res.Summary; s.OTFindingCount != 3 || s.HighCount != 2 || s.MediumCount != 1 || s.LowCount != 1 {
		t.Fatalf("unexpected summary: %+v", s)
	}
}
