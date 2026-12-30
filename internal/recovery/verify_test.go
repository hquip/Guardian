package recovery

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"guardian/internal/collector"
)

func baselineReady(scan collector.ScanResult) collector.ScanResult {
	scan.Host.OS = "linux"
	scan.Coverage = []collector.CoverageItem{{Dimension: collector.DimPersistence, Status: "已执行"}}
	scan.Sources = append(scan.Sources,
		collector.SourceStatus{Dimension: collector.DimPersistence, Part: "内核模块基线", Source: "/proc/modules", Status: collector.SourceRead},
		collector.SourceStatus{Dimension: collector.DimPersistence, Part: "eBPF", Source: "bpftool -j prog show", Status: collector.SourceRead},
		collector.SourceStatus{Dimension: collector.DimPersistence, Part: "eBPF", Source: "/sys/fs/bpf", Status: collector.SourceRead},
		collector.SourceStatus{Dimension: collector.DimAccounts, Source: "/etc/passwd", Status: collector.SourceRead},
		collector.SourceStatus{Dimension: collector.DimNetwork, Source: "网络连接表", Status: collector.SourceRead},
	)
	return scan
}

func TestVerifyBaselineReportsUnreadInventoriesWithoutDrift(t *testing.T) {
	empty := baselineReady(collector.ScanResult{})
	for _, tc := range []struct{ prefix, dimension string }{
		{"ACCT", collector.DimAccounts},
		{"PERSIST", collector.DimPersistence},
		{"LISTEN", collector.DimNetwork},
	} {
		t.Run(tc.prefix, func(t *testing.T) {
			full := baselineReady(collector.ScanResult{})
			switch tc.prefix {
			case "ACCT":
				full.Accounts = []collector.AccountItem{{Username: "new"}}
			case "PERSIST":
				full.Persistence = []collector.PersistenceItem{{Category: "cron", Name: "job", Command: "true"}}
			case "LISTEN":
				full.Connections = []collector.Connection{{LocalPort: 22, Status: "LISTEN"}}
			}
			emptyBaseline := collector.CaptureBaseline(&empty)
			if got := VerifyBaseline(emptyBaseline, full); got.Passed || got.AddedCount != 1 || len(got.Uncompared) != 0 {
				t.Fatalf("readable empty inventory must show an addition: %+v", got)
			}
			partial := baselineReady(collector.ScanResult{})
			partial.Sources = append(partial.Sources, collector.SourceStatus{Dimension: tc.dimension, Source: "unreadable", Status: collector.SourceNoPermission})
			for _, pair := range [][2]collector.ScanResult{{partial, full}, {full, partial}, {partial, partial}} {
				saved := collector.ParseBaseline(strings.Join(collector.CaptureBaseline(&pair[0]).Lines(), "\n"))
				got := VerifyBaseline(saved, pair[1])
				if got.Passed || got.AddedCount != 0 || got.RemovedCount != 0 || len(got.Uncompared) != 1 || got.Uncompared[0].Prefix != tc.prefix {
					t.Fatalf("unread inventory incorrectly compared: %+v", got)
				}
			}
		})
	}
}

func TestVerifyBaseline(t *testing.T) {
	clean := baselineReady(collector.ScanResult{
		Accounts:    []collector.AccountItem{{Username: "operator", UID: 1001}},
		Persistence: []collector.PersistenceItem{{Category: "cron", Name: "backup", Command: "backup"}},
		Connections: []collector.Connection{{LocalPort: 22, Status: "LISTEN"}},
	})
	fingerprints := collector.CaptureBaseline(&clean)
	if got := VerifyBaseline(fingerprints, clean); !got.Passed || got.AddedCount != 0 || got.RemovedCount != 0 {
		t.Fatal(got)
	}
	empty := baselineReady(collector.ScanResult{})
	if got := VerifyBaseline(collector.CaptureBaseline(&empty), empty); !got.Passed {
		t.Fatal(got)
	}
	after := baselineReady(collector.ScanResult{
		Accounts:    []collector.AccountItem{{Username: "intruder", UID: 1002}},
		Persistence: []collector.PersistenceItem{{Category: "systemd", Name: "new", Command: "new"}},
		Connections: []collector.Connection{{LocalPort: 443, Status: "LISTEN"}},
		Processes:   []collector.ProcessInfo{{PID: 15, Name: "unexpected", RiskLevel: collector.RiskHigh}},
	})
	got := VerifyBaseline(fingerprints, after)
	if got.Passed || got.AddedCount != 3 || got.RemovedCount != 3 ||
		len(got.Added.Accounts) != 1 || len(got.Added.Persistence) != 1 || len(got.Added.ListeningPorts) != 1 ||
		len(got.Removed.Accounts) != 1 || len(got.Removed.Persistence) != 1 || len(got.Removed.ListeningPorts) != 1 ||
		len(got.RemainingHighRisk) != 1 || !strings.Contains(got.RemainingHighRisk[0].Item, "unexpected") {
		t.Fatalf("%+v", got)
	}
	if got := VerifyBaseline(collector.CaptureBaseline(&after), after); got.Passed {
		t.Fatalf("risk alone passed: %+v", got)
	}
	clean.Timeouts = []collector.TimedOutPart{{Dimension: "账号", Part: "账号"}}
	if got := VerifyBaseline(fingerprints, clean); got.Passed || len(got.Timeouts) != 1 {
		t.Fatalf("incomplete scan passed: %+v", got)
	}
}

func TestVerifyBaselineRejectsOmittedProbes(t *testing.T) {
	capture := baselineReady(collector.ScanResult{EnabledProbes: []string{"-cloud-imds", "-k8s-api"}})
	path := filepath.Join(t.TempDir(), "baseline.txt")
	if err := os.WriteFile(path, []byte(strings.Join(collector.CaptureBaseline(&capture).Lines(), "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	clean, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name          string
		enabled, gaps []string
	}{
		{"same probes", capture.EnabledProbes, nil},
		{"omit IMDS", []string{"-k8s-api"}, []string{"-cloud-imds"}},
		{"omit Kubernetes", []string{"-cloud-imds"}, []string{"-k8s-api"}},
		{"omit both", nil, capture.EnabledProbes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rescan := baselineReady(collector.ScanResult{EnabledProbes: tc.enabled})
			got := VerifyBaseline(clean, rescan)
			if got.Passed != (len(tc.gaps) == 0) || len(got.Uncompared) != len(tc.gaps) ||
				got.AddedCount != 0 || got.RemovedCount != 0 || len(got.IncompleteSources) != 0 {
				t.Fatalf("unexpected verification: %+v", got)
			}
			for i, flag := range tc.gaps {
				gap := got.Uncompared[i]
				if gap.Prefix != flag || gap.Current.State != "未启用" || !strings.Contains(gap.Current.Detail, flag) {
					t.Errorf("expected actionable coverage gap for %q, got %+v", flag, gap)
				}
			}
		})
	}
}

func TestVerifyBaselineRejectsIncompleteSources(t *testing.T) {
	denied := collector.SourceStatus{Dimension: "账号", Source: "/etc/shadow", Status: collector.SourceNoPermission}
	scan := baselineReady(collector.ScanResult{Sources: []collector.SourceStatus{
		{Source: "/etc/passwd", Status: collector.SourceRead},
		{Source: "/var/log/audit", Status: collector.SourceNotFound},
	}})
	clean := collector.CaptureBaseline(&scan)
	if got := VerifyBaseline(clean, scan); !got.Passed || len(got.IncompleteSources) != 0 {
		t.Fatalf("available sources should pass: %+v", got)
	}
	scan.Sources = append(scan.Sources, denied)
	if got := VerifyBaseline(clean, scan); got.Passed || len(got.IncompleteSources) != 1 ||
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
	scan := baselineReady(collector.ScanResult{Sources: []collector.SourceStatus{limit}})
	clean := collector.CaptureBaseline(&scan)
	got := VerifyBaseline(clean, scan)
	if !got.Passed || len(got.IncompleteSources) != 1 || got.IncompleteSources[0] != limit ||
		!strings.Contains(got.Summary, "1 个因基线已缺相同依赖或执行痕迹/文件时间线触发上限，不影响复核") {
		t.Fatalf("execution-history limit should be reported without blocking verification: %+v", got)
	}

	for _, tc := range []struct {
		source collector.SourceStatus
		pass   bool
	}{
		{collector.SourceStatus{Dimension: collector.DimAccounts, Source: "/etc/shadow", Status: collector.SourceNoPermission}, false},
		{collector.SourceStatus{Dimension: collector.DimExecArtifacts, Source: "/proc/1/exe", Status: collector.SourceNoPermission}, false},
		{collector.SourceStatus{Dimension: collector.DimExecArtifacts, Source: "lastcomm", Status: collector.SourceMissingDep}, false},
		{collector.SourceStatus{Dimension: collector.DimAccounts, Source: "/etc/passwd", Status: collector.SourceHitLimit}, false},
	} {
		scan = baselineReady(collector.ScanResult{Sources: []collector.SourceStatus{limit, tc.source}})
		if got := VerifyBaseline(clean, scan); got.Passed != tc.pass || len(got.IncompleteSources) != 2 {
			t.Errorf("source %+v: want pass=%t, got %+v", tc.source, tc.pass, got)
		}
	}
}

func TestVerifyBaselineWithOptionalGaps(t *testing.T) {
	missing := collector.SourceStatus{Dimension: collector.DimPersistence, Source: "redis-cli", Status: collector.SourceMissingDep}
	limit := collector.SourceStatus{Dimension: collector.DimFileTimeline, Source: "/home", Status: collector.SourceHitLimit}
	before := baselineReady(collector.ScanResult{
		Sources:     []collector.SourceStatus{missing},
		Connections: []collector.Connection{{LocalPort: 32768, Status: "LISTEN"}},
	})
	clean := collector.ParseBaseline(strings.Join(collector.CaptureBaseline(&before).Lines(), "\n"))
	after := baselineReady(collector.ScanResult{
		Sources:     []collector.SourceStatus{missing, limit},
		Connections: []collector.Connection{{LocalPort: 32768, Status: "LISTEN"}},
	})
	got := VerifyBaseline(clean, after)
	if !got.Passed || !slices.Equal(got.IncompleteSources, []collector.SourceStatus{missing, limit}) ||
		len(got.Uncompared) != 1 || got.Uncompared[0].Prefix != "PERSIST" ||
		got.AddedCount != 0 || got.RemovedCount != 0 {
		t.Fatalf("non-blocking conditions should remain visible: %+v", got)
	}
	for _, tc := range []struct {
		name string
		edit func(*collector.ScanResult)
	}{
		{"account", func(s *collector.ScanResult) { s.Accounts = []collector.AccountItem{{Username: "residue"}} }},
		{"persistence", func(s *collector.ScanResult) {
			s.Persistence = []collector.PersistenceItem{{Category: "cron", Name: "residue"}}
		}},
		{"listener", func(s *collector.ScanResult) {
			s.Connections = []collector.Connection{{LocalPort: 19999, Status: "LISTEN"}}
		}},
		{"added listener in ephemeral range", func(s *collector.ScanResult) {
			s.Connections = append(slices.Clone(s.Connections), collector.Connection{LocalPort: 40000, Status: "LISTEN"})
		}},
		{"removed listener in ephemeral range", func(s *collector.ScanResult) { s.Connections = nil }},
		{"permission denied", func(s *collector.ScanResult) {
			s.Sources = append(s.Sources, collector.SourceStatus{Dimension: collector.DimPersistence, Source: "protected", Status: collector.SourceNoPermission})
		}},
		{"one-sided gap", func(s *collector.ScanResult) { s.Sources = s.Sources[1:] }},
		{"newly missing source in the same inventory", func(s *collector.ScanResult) {
			s.Sources = append(s.Sources, collector.SourceStatus{Dimension: collector.DimPersistence, Source: "psql", Status: collector.SourceMissingDep})
		}},
		{"high risk", func(s *collector.ScanResult) {
			s.Processes = []collector.ProcessInfo{{Name: "residue", RiskLevel: collector.RiskHigh}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scan := after
			scan.Sources = slices.Clone(after.Sources)
			tc.edit(&scan)
			if result := VerifyBaseline(clean, scan); result.Passed {
				t.Fatalf("blocking condition passed: %+v", result)
			}
		})
	}
}

func TestVerifyBaselineRequiresRecordedMissingDependency(t *testing.T) {
	source := collector.SourceStatus{Dimension: collector.DimExecArtifacts, Part: "process accounting", Source: "lastcomm|local", Status: collector.SourceRead}
	before := baselineReady(collector.ScanResult{Sources: []collector.SourceStatus{source}})
	source.Status = collector.SourceMissingDep
	after := baselineReady(collector.ScanResult{Sources: []collector.SourceStatus{source}})
	path := filepath.Join(t.TempDir(), "clean.txt")
	for _, tc := range []struct {
		name string
		scan collector.ScanResult
		pass bool
	}{
		{"dependency present at baseline", before, false},
		{"same dependency missing at baseline", after, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(strings.Join(collector.CaptureBaseline(&tc.scan).Lines(), "\n")), 0600); err != nil {
				t.Fatal(err)
			}
			clean, err := LoadBaseline(path)
			if err != nil {
				t.Fatal(err)
			}
			got := VerifyBaseline(clean, after)
			if got.Passed != tc.pass || !slices.Equal(got.IncompleteSources, []collector.SourceStatus{source}) {
				t.Fatalf("want pass=%t and visible missing dependency: %+v", tc.pass, got)
			}
		})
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
	if got, err := LoadBaseline(path); err != nil || !slices.Equal(got.Fingerprints, []string{"ACCT|root|0|/bin/bash", "LISTEN|22"}) {
		t.Fatal(got, err)
	}
	if err := os.WriteFile(path, []byte("not a fingerprint"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBaseline(path); err == nil {
		t.Fatal("malformed file accepted")
	}
}

func TestRecoveryUsesSavedKernelAndEbpfBaseline(t *testing.T) {
	scan := baselineReady(collector.ScanResult{
		KernelModules: []string{"overlay"},
		EbpfInventory: []string{"EBPF|xdp|sample|a1", "EBPF_PIN|/sys/fs/bpf/sample"},
	})
	path := filepath.Join(t.TempDir(), "clean.txt")
	if err := os.WriteFile(path, []byte(strings.Join(collector.CaptureBaseline(&scan).Lines(), "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	clean, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := VerifyBaseline(clean, scan); !got.Passed || len(got.Uncompared) != 0 {
		t.Fatalf("unchanged complete baseline: %+v", got)
	}
	scan.KernelModules = []string{"nf_tables"}
	scan.EbpfInventory = []string{"EBPF|xdp|sample|a2", "EBPF_PIN|/sys/fs/bpf/other"}
	got := VerifyBaseline(clean, scan)
	if got.Passed || got.AddedCount != 3 || got.RemovedCount != 3 ||
		!slices.Equal(got.Added.KernelModules, []string{"KMOD|nf_tables"}) ||
		!slices.Equal(got.Added.EbpfPrograms, []string{"EBPF|xdp|sample|a2"}) ||
		!slices.Equal(got.Removed.EbpfPins, []string{"EBPF_PIN|/sys/fs/bpf/sample"}) {
		t.Fatalf("kernel and eBPF drift: %+v", got)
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
