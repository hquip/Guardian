package recovery

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/internal/collector"
)

func TestVerifyBaseline(t *testing.T) {
	clean := collector.ScanResult{
		Accounts:    []collector.AccountItem{{Username: "operator", UID: 1001}},
		Persistence: []collector.PersistenceItem{{Category: "cron", Name: "backup", Command: "backup"}},
		Connections: []collector.Connection{{LocalPort: 22, Status: "LISTEN"}},
	}
	fingerprints := collector.BaselineFingerprints(&clean)
	if got := VerifyBaseline(fingerprints, clean); !got.Passed || got.AddedCount != 0 || got.RemovedCount != 0 {
		t.Fatal(got)
	}
	if got := VerifyBaseline(nil, collector.ScanResult{}); !got.Passed {
		t.Fatal(got)
	}
	after := collector.ScanResult{
		Accounts:    []collector.AccountItem{{Username: "intruder", UID: 1002}},
		Persistence: []collector.PersistenceItem{{Category: "systemd", Name: "new", Command: "new"}},
		Connections: []collector.Connection{{LocalPort: 443, Status: "LISTEN"}},
		Processes:   []collector.ProcessInfo{{PID: 15, Name: "unexpected", RiskLevel: collector.RiskHigh}},
	}
	got := VerifyBaseline(fingerprints, after)
	if got.Passed || got.AddedCount != 3 || got.RemovedCount != 3 ||
		len(got.Added.Accounts) != 1 || len(got.Added.Persistence) != 1 || len(got.Added.ListeningPorts) != 1 ||
		len(got.Removed.Accounts) != 1 || len(got.Removed.Persistence) != 1 || len(got.Removed.ListeningPorts) != 1 ||
		len(got.RemainingHighRisk) != 1 || !strings.Contains(got.RemainingHighRisk[0].Item, "unexpected") {
		t.Fatalf("%+v", got)
	}
	if got := VerifyBaseline(collector.BaselineFingerprints(&after), after); got.Passed {
		t.Fatalf("risk alone passed: %+v", got)
	}
	clean.Timeouts = []collector.TimedOutPart{{Dimension: "账号", Part: "账号"}}
	if got := VerifyBaseline(fingerprints, clean); got.Passed || len(got.Timeouts) != 1 {
		t.Fatalf("incomplete scan passed: %+v", got)
	}
}

func TestVerifyBaselineRejectsIncompleteSources(t *testing.T) {
	denied := collector.SourceStatus{Dimension: "账号", Source: "/etc/shadow", Status: collector.SourceNoPermission}
	scan := collector.ScanResult{Sources: []collector.SourceStatus{
		{Source: "/etc/passwd", Status: collector.SourceRead},
		{Source: "/var/log/audit", Status: collector.SourceNotFound},
	}}
	if got := VerifyBaseline(nil, scan); !got.Passed || len(got.IncompleteSources) != 0 {
		t.Fatalf("available sources should pass: %+v", got)
	}
	scan.Sources = append(scan.Sources, denied)
	if got := VerifyBaseline(nil, scan); got.Passed || len(got.IncompleteSources) != 1 ||
		got.IncompleteSources[0] != denied || !strings.Contains(got.Summary, "1 个采集源未完整读取") {
		t.Fatalf("denied source must block verification: %+v", got)
	}
}

func TestVerifyBaselineExecArtifactLimitDoesNotBlock(t *testing.T) {
	limit := collector.SourceStatus{
		Dimension: collector.DimExecArtifacts,
		Source:    "journalctl (sudo/cron)",
		Status:    collector.SourceHitLimit,
	}
	scan := collector.ScanResult{Sources: []collector.SourceStatus{limit}}
	got := VerifyBaseline(nil, scan)
	if !got.Passed || len(got.IncompleteSources) != 1 || got.IncompleteSources[0] != limit ||
		!strings.Contains(got.Summary, "1 个执行痕迹采集源触发上限，不影响复核") {
		t.Fatalf("execution-history limit should be reported without blocking verification: %+v", got)
	}

	for _, source := range []collector.SourceStatus{
		{Dimension: collector.DimAccounts, Source: "/etc/shadow", Status: collector.SourceNoPermission},
		{Dimension: collector.DimExecArtifacts, Source: "/proc/1/exe", Status: collector.SourceNoPermission},
		{Dimension: collector.DimExecArtifacts, Source: "lastcomm", Status: collector.SourceMissingDep},
		{Dimension: collector.DimAccounts, Source: "/etc/passwd", Status: collector.SourceHitLimit},
	} {
		scan.Sources = []collector.SourceStatus{limit, source}
		if got := VerifyBaseline(nil, scan); got.Passed || len(got.IncompleteSources) != 2 {
			t.Errorf("source %+v must still block verification: %+v", source, got)
		}
	}
}

func TestLoadBaseline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clean.txt")
	if _, err := LoadBaseline(path); err == nil {
		t.Fatal("missing file accepted")
	}
	if err := os.WriteFile(path, []byte("ACCT|root|0|/bin/bash\r\n\r\nLISTEN|22\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadBaseline(path); err != nil || len(got) != 2 || got[1] != "LISTEN|22" {
		t.Fatal(got, err)
	}
	if err := os.WriteFile(path, []byte("not a fingerprint"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBaseline(path); err == nil {
		t.Fatal("malformed file accepted")
	}
}

func TestLinuxRecoveryPlanBaselineVerification(t *testing.T) {
	options := Options{OS: "linux", BaselinePath: "/trusted/host's baseline.txt"}
	plan := BuildPlan(collector.ScanResult{}, options)
	found := false
	for _, a := range plan.Actions {
		if a.Stage == "verify" && strings.Contains(a.Command, "-recover-baseline "+shellQuote(options.BaselinePath)) {
			found = true
		}
	}
	if !found {
		t.Fatal(plan.Actions)
	}
	script, _, err := GenerateScript(plan)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"BASELINE=" + shellQuote(options.BaselinePath), `[ "${1:-}" = verify ]`, `"$GUARDIAN" -recover-baseline "$BASELINE"`, "guardian-baseline-verify.json"} {
		if !strings.Contains(string(script), want) {
			t.Errorf("script missing %q", want)
		}
	}
	options.OS = "windows"
	if got := BuildPlan(collector.ScanResult{}, options); got.BaselinePath != "" {
		t.Fatal(got.BaselinePath)
	}
}
