package replay

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"reflect"
	"strings"
	"testing"

	"guardian/model"
)

func TestAttackReplaySuite(t *testing.T) {
	r := DefaultSuite().Run()
	t.Logf("\n%s", r.FormatText())
	if got := r.Overall; got.DetectionRate != 100 || got.FalseAlarmRate != 0 || got.Errors != 0 {
		t.Errorf("expected 100%% detection, 0%% false alarms and no errors, got %+v", got)
	}
	if len(r.Categories) != 8 {
		t.Errorf("expected 8 replay categories, got %d", len(r.Categories))
	}
	for _, m := range r.Categories {
		if m.AttackCases == 0 || m.BenignCases == 0 {
			t.Errorf("category %q must contain both attack and benign cases", m.Category)
		}
	}
	for _, result := range r.Results {
		if result.Error != "" || result.FalseAlarm || result.Kind == CaseAttack && !result.Detected {
			t.Logf("%s findings: %+v", result.ID, result.Findings)
		}
	}
}

func TestReplayMetricsCalculation(t *testing.T) {
	var dirs []string
	with := func(findings ...Finding) func(string) ([]Finding, error) {
		return func(dir string) ([]Finding, error) {
			if _, err := os.Stat(dir); err != nil {
				return nil, err
			}
			dirs = append(dirs, dir)
			return findings, nil
		}
	}
	r := (Suite{Cases: []Case{
		{ID: "detected", Category: "Web", Kind: CaseAttack, MinSeverity: model.RiskMedium, ExpectSubstr: "SiGnAtUrE",
			Run: with(Finding{Detail: "signature matched", Severity: model.RiskHigh})},
		{ID: "miss", Category: "Web", Kind: CaseAttack, MinSeverity: model.RiskMedium, ExpectSubstr: "signature",
			Run: with(Finding{Title: "signature", Severity: model.RiskLow}, Finding{Title: "another finding", Severity: model.RiskHigh})},
		{ID: "clean", Category: "Cloud", Kind: CaseBenign, Run: with(Finding{Severity: model.RiskLow})},
		{ID: "default-threshold", Category: "Cloud", Kind: CaseBenign, Run: with(Finding{Severity: model.RiskMedium})},
		{ID: "custom-threshold", Category: "Web", Kind: CaseBenign, MinSeverity: model.RiskLow, Run: with(Finding{Severity: model.RiskLow})},
		{ID: "error", Category: "Other", Kind: CaseAttack, Run: func(dir string) ([]Finding, error) {
			dirs = append(dirs, dir)
			return []Finding{{Severity: model.RiskHigh}}, errors.New("fixture failed")
		}},
	}}).Run()
	got := r.Overall
	if math.Abs(got.DetectionRate-100.0/3) > 1e-10 || math.Abs(got.FalseAlarmRate-200.0/3) > 1e-10 {
		t.Errorf("unexpected overall rates: detection = %g, false alarms = %g", got.DetectionRate, got.FalseAlarmRate)
	}
	got.DetectionRate, got.FalseAlarmRate = 0, 0
	want := CategoryMetrics{Category: "Overall", AttackCases: 3, DetectedAttacks: 1, BenignCases: 3, FalseAlarms: 2, Errors: 1}
	if got != want {
		t.Errorf("overall counts = %+v; want %+v", got, want)
	}
	wantCategories := []CategoryMetrics{
		{Category: "Cloud", BenignCases: 2, FalseAlarms: 1, FalseAlarmRate: 50},
		{Category: "Other", AttackCases: 1, Errors: 1},
		{Category: "Web", AttackCases: 2, DetectedAttacks: 1, BenignCases: 1, FalseAlarms: 1, DetectionRate: 50, FalseAlarmRate: 100},
	}
	if !reflect.DeepEqual(r.Categories, wantCategories) {
		t.Errorf("category metrics = %+v; want %+v", r.Categories, wantCategories)
	}
	reportText := r.FormatText()
	for _, want := range []string{"Detection Rate", "False Alarm Rate", "33.33%", "66.67%", "MISS miss", "FALSE ALARM default-threshold", "FALSE ALARM custom-threshold", "ERROR error", "fixture failed"} {
		if !strings.Contains(reportText, want) {
			t.Errorf("report missing %q:\n%s", want, reportText)
		}
	}
	data, err := r.FormatJSON()
	if err != nil {
		t.Fatal(err)
	}
	var decoded Report
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decoded, r) {
		t.Errorf("JSON decoded as %+v; want %+v", decoded, r)
	}
	seen := map[string]bool{}
	for _, dir := range dirs {
		if seen[dir] {
			t.Errorf("case reused temporary directory %q", dir)
		}
		seen[dir] = true
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected temporary directory to be removed, got %v", err)
		}
	}
}

func TestEmptyReplaySuite(t *testing.T) {
	r := (Suite{}).Run()
	if r.Overall != (CategoryMetrics{Category: "Overall"}) || len(r.Results) != 0 || len(r.Categories) != 0 {
		t.Fatalf("empty report: %+v", r)
	}
	if _, err := r.FormatJSON(); err != nil {
		t.Fatal(err)
	}
}
