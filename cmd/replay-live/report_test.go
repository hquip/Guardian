package main

import (
	"strings"
	"testing"

	"guardian/model"
)

func TestPrintReport(t *testing.T) {
	clean := model.ScanResult{
		Summary: model.Summary{HighCount: 1, MediumCount: 1},
		EventLogs: []model.EventLogItem{
			{Category: "empty log", RiskLevel: model.RiskHigh},
			{Category: "baseline signal", RiskLevel: model.RiskMedium},
			{Category: "not a false alarm", RiskLevel: model.RiskLow},
		},
	}
	canary := model.ScanResult{
		Persistence: []model.PersistenceItem{
			{Category: "cron", Location: "/etc/cron.d/replay-canary", Name: "replay-canary", RiskLevel: model.RiskHigh},
			{Category: "cron", Location: "/elsewhere/replay-canary", Name: "replay-canary", RiskLevel: model.RiskHigh},
		},
		Connections: []model.Connection{
			{Proto: "tcp", LocalAddr: "127.0.0.1", LocalPort: 4444, Status: "LISTEN", RiskLevel: model.RiskInfo},
		},
		FileTimeline: []model.FileTimelineItem{
			{Path: "/var/www/html/canary.php", RiskLevel: model.RiskMedium},
		},
	}
	var out strings.Builder
	printReport(&out, clean, canary)
	for _, want := range []string{"High=1 Medium=1", "[high] event: empty log", "[medium] event: baseline signal",
		"Cron persistence DETECTED [high] cron: replay-canary", "Loopback TCP listener MISSED", "PHP webshell signature MISSED",
		"Detection rate: 1 / 15 (6.67%)"} {
		if !strings.Contains(oneLine(out.String()), want) {
			t.Errorf("report missing %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "not a false alarm") {
		t.Errorf("report incorrectly includes low-risk baseline finding")
	}
}

func TestEmptyReport(t *testing.T) {
	var out strings.Builder
	printReport(&out, model.ScanResult{}, model.ScanResult{})
	if !strings.Contains(out.String(), "High=0 Medium=0") || !strings.Contains(out.String(), "Detection rate: 0 / 15 (0.00%)") {
		t.Errorf("unexpected report for empty scans:\n%s", out.String())
	}
}

func TestParseScan(t *testing.T) {
	result, err := parseScan([]byte(`{"host":{"os":"linux"},"scanTime":"2026-01-01","summary":{"highCount":1}}`))
	if err != nil || result.Summary.HighCount != 1 {
		t.Fatalf("parseScan: got highCount=%d, err=%v", result.Summary.HighCount, err)
	}
	for _, bad := range []string{"", "{", "null", "{}", `{"host":{"os":"windows"},"scanTime":"2026-01-01"}`} {
		if _, err := parseScan([]byte(bad)); err == nil {
			t.Errorf("parseScan accepted %q", bad)
		}
	}
}
