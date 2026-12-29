package report

import (
	"strings"
	"testing"

	"guardian/internal/collector"
)

func TestBuildRecoveryReportRansomwareSignals(t *testing.T) {
	res := collector.ScanResult{
		Host: collector.HostInfo{Hostname: "victim", Platform: "windows"},
		Processes: []collector.ProcessInfo{{
			Name:        "encryptor.exe",
			Exe:         `C:\Users\Public\encryptor.exe`,
			RiskLevel:   collector.RiskHigh,
			RiskReasons: []string{"疑似勒索加密进程"},
		}},
		EventLogs: []collector.EventLogItem{{
			EventID:     4688,
			Category:    "可疑进程",
			Detail:      "vssadmin delete shadows /all",
			RiskLevel:   collector.RiskHigh,
			RiskReasons: []string{"删除卷影副本"},
		}},
		Summary: collector.Summary{HighCount: 2},
	}

	report := BuildRecoveryReport(res)
	if report.IncidentLevel != "严重" {
		t.Fatalf("IncidentLevel = %q, want 严重", report.IncidentLevel)
	}
	if !strings.Contains(report.RestoreMode, "备份") {
		t.Fatalf("RestoreMode = %q, want backup-oriented restore mode", report.RestoreMode)
	}
	if len(report.RootCauses) == 0 {
		t.Fatal("RootCauses is empty")
	}
}

func TestRecoveryHTMLRenders(t *testing.T) {
	res := collector.ScanResult{Host: collector.HostInfo{Hostname: "host1"}, Summary: collector.Summary{}}
	data, err := RecoveryHTML(res)
	if err != nil {
		t.Fatalf("RecoveryHTML returned error: %v", err)
	}
	if !strings.Contains(string(data), "Guardian AI 快速恢复与溯源报告") {
		t.Fatalf("RecoveryHTML missing report title")
	}
}
