package recovery

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"guardian/model"
	scanpkg "guardian/scan"
)

func baselineReady(scan model.ScanResult) model.ScanResult {
	scan.Host.OS = "linux"
	scan.Coverage = []model.CoverageItem{{Dimension: model.DimPersistence, Status: "已执行"}}
	scan.Sources = append(scan.Sources,
		model.SourceStatus{Dimension: model.DimPersistence, Part: "内核模块基线", Source: "/proc/modules", Status: model.SourceRead},
		model.SourceStatus{Dimension: model.DimPersistence, Part: "eBPF", Source: "bpftool -j prog show", Status: model.SourceRead},
		model.SourceStatus{Dimension: model.DimPersistence, Part: "eBPF", Source: "/sys/fs/bpf", Status: model.SourceRead},
		model.SourceStatus{Dimension: model.DimAccounts, Source: "/etc/passwd", Status: model.SourceRead},
		model.SourceStatus{Dimension: model.DimNetwork, Source: "网络连接表", Status: model.SourceRead},
	)
	return scan
}

func TestVerifyBaselineReportsUnreadInventoriesWithoutDrift(t *testing.T) {
	empty := baselineReady(model.ScanResult{})
	for _, tc := range []struct{ prefix, dimension string }{
		{"ACCT", model.DimAccounts},
		{"PERSIST", model.DimPersistence},
		{"LISTEN", model.DimNetwork},
	} {
		t.Run(tc.prefix, func(t *testing.T) {
			full := baselineReady(model.ScanResult{})
			switch tc.prefix {
			case "ACCT":
				full.Accounts = []model.AccountItem{{Username: "new"}}
			case "PERSIST":
				full.Persistence = []model.PersistenceItem{{Category: "cron", Name: "job", Command: "true"}}
			case "LISTEN":
				full.Connections = []model.Connection{{LocalPort: 22, Status: "LISTEN"}}
			}
			emptyBaseline := scanpkg.CaptureBaseline(&empty)
			if got := VerifyBaseline(emptyBaseline, full); got.Passed || got.AddedCount != 1 || len(got.Uncompared) != 0 {
				t.Fatalf("readable empty inventory must show an addition: %+v", got)
			}
			partial := baselineReady(model.ScanResult{})
			partial.Sources = append(partial.Sources, model.SourceStatus{Dimension: tc.dimension, Source: "unreadable", Status: model.SourceNoPermission})
			for _, pair := range [][2]model.ScanResult{{partial, full}, {full, partial}, {partial, partial}} {
				saved := scanpkg.ParseBaseline(strings.Join(scanpkg.CaptureBaseline(&pair[0]).Lines(), "\n"))
				got := VerifyBaseline(saved, pair[1])
				if got.Passed || got.AddedCount != 0 || got.RemovedCount != 0 || len(got.Uncompared) != 1 || got.Uncompared[0].Prefix != tc.prefix {
					t.Fatalf("unread inventory incorrectly compared: %+v", got)
				}
			}
		})
	}
}

func TestVerifyBaseline(t *testing.T) {
	clean := baselineReady(model.ScanResult{
		Accounts:    []model.AccountItem{{Username: "operator", UID: 1001}},
		Persistence: []model.PersistenceItem{{Category: "cron", Name: "backup", Command: "backup"}},
		Connections: []model.Connection{{LocalPort: 22, Status: "LISTEN"}},
	})
	fingerprints := scanpkg.CaptureBaseline(&clean)
	if got := VerifyBaseline(fingerprints, clean); !got.Passed || got.AddedCount != 0 || got.RemovedCount != 0 {
		t.Fatal(got)
	}
	empty := baselineReady(model.ScanResult{})
	if got := VerifyBaseline(scanpkg.CaptureBaseline(&empty), empty); !got.Passed {
		t.Fatal(got)
	}
	after := baselineReady(model.ScanResult{
		Accounts:    []model.AccountItem{{Username: "intruder", UID: 1002}},
		Persistence: []model.PersistenceItem{{Category: "systemd", Name: "new", Command: "new"}},
		Connections: []model.Connection{{LocalPort: 443, Status: "LISTEN"}},
		Processes:   []model.ProcessInfo{{PID: 15, Name: "unexpected", RiskLevel: model.RiskHigh}},
	})
	got := VerifyBaseline(fingerprints, after)
	if got.Passed || got.AddedCount != 3 || got.RemovedCount != 3 ||
		len(got.Added.Accounts) != 1 || len(got.Added.Persistence) != 1 || len(got.Added.ListeningPorts) != 1 ||
		len(got.Removed.Accounts) != 1 || len(got.Removed.Persistence) != 1 || len(got.Removed.ListeningPorts) != 1 ||
		len(got.RemainingHighRisk) != 1 || !strings.Contains(got.RemainingHighRisk[0].Item, "unexpected") {
		t.Fatalf("%+v", got)
	}
	if got := VerifyBaseline(scanpkg.CaptureBaseline(&after), after); got.Passed {
		t.Fatalf("risk alone passed: %+v", got)
	}
	clean.Timeouts = []model.TimedOutPart{{Dimension: "账号", Part: "账号"}}
	if got := VerifyBaseline(fingerprints, clean); got.Passed || len(got.Timeouts) != 1 {
		t.Fatalf("incomplete scan passed: %+v", got)
	}
}

func TestLoadBaselineAndVerifyWebFiles(t *testing.T) {
	old := "WEBFILE|/var/www/index.html|" + strings.Repeat("a", 64)
	next := "WEBFILE|/var/www/index.html|" + strings.Repeat("b", 64)
	clean := baselineReady(model.ScanResult{WebFileInventory: []string{old}})
	path := filepath.Join(t.TempDir(), "baseline.txt")
	if err := os.WriteFile(path, []byte(strings.Join(scanpkg.CaptureBaseline(&clean).Lines(), "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	saved, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := VerifyBaseline(saved, clean); !got.Passed {
		t.Fatalf("unchanged web baseline failed: %+v", got)
	}
	clean.WebFileInventory = []string{next}
	got := VerifyBaseline(saved, clean)
	if got.Passed || !slices.Equal(got.Added.WebFiles, []string{next}) || !slices.Equal(got.Removed.WebFiles, []string{old}) ||
		got.AddedCount != 1 || got.RemovedCount != 1 {
		t.Fatalf("web-file drift missing from recovery verification: %+v", got)
	}
}

func TestVerifyBaselineRejectsOmittedProbes(t *testing.T) {
	capture := baselineReady(model.ScanResult{EnabledProbes: []string{"-cloud-imds", "-k8s-api"}})
	path := filepath.Join(t.TempDir(), "baseline.txt")
	if err := os.WriteFile(path, []byte(strings.Join(scanpkg.CaptureBaseline(&capture).Lines(), "\n")), 0o600); err != nil {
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
			rescan := baselineReady(model.ScanResult{EnabledProbes: tc.enabled})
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
	denied := model.SourceStatus{Dimension: "账号", Source: "/etc/shadow", Status: model.SourceNoPermission}
	scan := baselineReady(model.ScanResult{Sources: []model.SourceStatus{
		{Source: "/etc/passwd", Status: model.SourceRead},
		{Source: "/var/log/audit", Status: model.SourceNotFound},
	}})
	clean := scanpkg.CaptureBaseline(&scan)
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
	limit := model.SourceStatus{
		Dimension: model.DimExecArtifacts,
		Source:    "journalctl (sudo/cron)",
		Status:    model.SourceHitLimit,
	}
	scan := baselineReady(model.ScanResult{Sources: []model.SourceStatus{limit}})
	clean := scanpkg.CaptureBaseline(&scan)
	got := VerifyBaseline(clean, scan)
	if !got.Passed || len(got.IncompleteSources) != 1 || got.IncompleteSources[0] != limit ||
		!strings.Contains(got.Summary, "1 个因基线已缺相同依赖或执行痕迹/文件时间线触发上限，不影响复核") {
		t.Fatalf("execution-history limit should be reported without blocking verification: %+v", got)
	}

	for _, tc := range []struct {
		source model.SourceStatus
		pass   bool
	}{
		{model.SourceStatus{Dimension: model.DimAccounts, Source: "/etc/shadow", Status: model.SourceNoPermission}, false},
		{model.SourceStatus{Dimension: model.DimExecArtifacts, Source: "/proc/1/exe", Status: model.SourceNoPermission}, false},
		{model.SourceStatus{Dimension: model.DimExecArtifacts, Source: "lastcomm", Status: model.SourceMissingDep}, false},
		{model.SourceStatus{Dimension: model.DimAccounts, Source: "/etc/passwd", Status: model.SourceHitLimit}, false},
	} {
		scan = baselineReady(model.ScanResult{Sources: []model.SourceStatus{limit, tc.source}})
		if got := VerifyBaseline(clean, scan); got.Passed != tc.pass || len(got.IncompleteSources) != 2 {
			t.Errorf("source %+v: want pass=%t, got %+v", tc.source, tc.pass, got)
		}
	}
}

func TestVerifyBaselineWithOptionalGaps(t *testing.T) {
	missing := model.SourceStatus{Dimension: model.DimPersistence, Source: "redis-cli", Status: model.SourceMissingDep}
	limit := model.SourceStatus{Dimension: model.DimFileTimeline, Source: "/home", Status: model.SourceHitLimit}
	before := baselineReady(model.ScanResult{
		Sources:     []model.SourceStatus{missing},
		Connections: []model.Connection{{LocalPort: 32768, Status: "LISTEN"}},
	})
	clean := scanpkg.ParseBaseline(strings.Join(scanpkg.CaptureBaseline(&before).Lines(), "\n"))
	after := baselineReady(model.ScanResult{
		Sources:     []model.SourceStatus{missing, limit},
		Connections: []model.Connection{{LocalPort: 32768, Status: "LISTEN"}},
	})
	got := VerifyBaseline(clean, after)
	if !got.Passed || !slices.Equal(got.IncompleteSources, []model.SourceStatus{missing, limit}) ||
		len(got.Uncompared) != 1 || got.Uncompared[0].Prefix != "PERSIST" ||
		got.AddedCount != 0 || got.RemovedCount != 0 {
		t.Fatalf("non-blocking conditions should remain visible: %+v", got)
	}
	for _, tc := range []struct {
		name string
		edit func(*model.ScanResult)
	}{
		{"account", func(s *model.ScanResult) { s.Accounts = []model.AccountItem{{Username: "residue"}} }},
		{"persistence", func(s *model.ScanResult) {
			s.Persistence = []model.PersistenceItem{{Category: "cron", Name: "residue"}}
		}},
		{"listener", func(s *model.ScanResult) {
			s.Connections = []model.Connection{{LocalPort: 19999, Status: "LISTEN"}}
		}},
		{"added listener in ephemeral range", func(s *model.ScanResult) {
			s.Connections = append(slices.Clone(s.Connections), model.Connection{LocalPort: 40000, Status: "LISTEN"})
		}},
		{"removed listener in ephemeral range", func(s *model.ScanResult) { s.Connections = nil }},
		{"permission denied", func(s *model.ScanResult) {
			s.Sources = append(s.Sources, model.SourceStatus{Dimension: model.DimPersistence, Source: "protected", Status: model.SourceNoPermission})
		}},
		{"one-sided gap", func(s *model.ScanResult) { s.Sources = s.Sources[1:] }},
		{"newly missing source in the same inventory", func(s *model.ScanResult) {
			s.Sources = append(s.Sources, model.SourceStatus{Dimension: model.DimPersistence, Source: "psql", Status: model.SourceMissingDep})
		}},
		{"high risk", func(s *model.ScanResult) {
			s.Processes = []model.ProcessInfo{{Name: "residue", RiskLevel: model.RiskHigh}}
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
	source := model.SourceStatus{Dimension: model.DimExecArtifacts, Part: "process accounting", Source: "lastcomm|local", Status: model.SourceRead}
	before := baselineReady(model.ScanResult{Sources: []model.SourceStatus{source}})
	source.Status = model.SourceMissingDep
	after := baselineReady(model.ScanResult{Sources: []model.SourceStatus{source}})
	path := filepath.Join(t.TempDir(), "clean.txt")
	for _, tc := range []struct {
		name string
		scan model.ScanResult
		pass bool
	}{
		{"dependency present at baseline", before, false},
		{"same dependency missing at baseline", after, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(strings.Join(scanpkg.CaptureBaseline(&tc.scan).Lines(), "\n")), 0600); err != nil {
				t.Fatal(err)
			}
			clean, err := LoadBaseline(path)
			if err != nil {
				t.Fatal(err)
			}
			got := VerifyBaseline(clean, after)
			if got.Passed != tc.pass || !slices.Equal(got.IncompleteSources, []model.SourceStatus{source}) {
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
	scan := baselineReady(model.ScanResult{
		KernelModules: []string{"overlay"},
		EbpfInventory: []string{"EBPF|xdp|sample|a1", "EBPF_PIN|/sys/fs/bpf/sample"},
	})
	path := filepath.Join(t.TempDir(), "clean.txt")
	if err := os.WriteFile(path, []byte(strings.Join(scanpkg.CaptureBaseline(&scan).Lines(), "\n")), 0o600); err != nil {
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
	plan := BuildPlan(model.ScanResult{}, options)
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
	plan = BuildPlan(model.ScanResult{}, options)
	if plan.BaselinePath != options.BaselinePath || !slices.ContainsFunc(plan.Actions, func(a PlannedAction) bool {
		return a.Stage == "verify" && strings.HasPrefix(a.Command, "& ") && strings.HasSuffix(a.Command, " -recover-baseline "+psQuote(options.BaselinePath))
	}) {
		t.Fatal(plan)
	}
	script, _, err = GenerateScript(plan)
	if err != nil || !strings.HasPrefix(string(script), "\xEF\xBB\xBF") || !strings.Contains(string(script), `if ($Verify)`) ||
		!strings.Contains(string(script), "-recover-baseline "+psQuote(options.BaselinePath)) ||
		!strings.Contains(string(script), "exit $LASTEXITCODE") {
		t.Fatalf("Windows baseline verification script: %s, %v", script, err)
	}
}

func TestVerifyWindowsBaseline(t *testing.T) {
	scan := model.ScanResult{
		Host:        model.HostInfo{OS: "windows"},
		Accounts:    []model.AccountItem{{Username: "Operator", SID: "S-1-5-21-1001"}},
		Persistence: []model.PersistenceItem{{Category: "驱动", Name: "ExampleDriver", Command: `C:\Drivers\example.sys`}},
		Connections: []model.Connection{{LocalPort: 443, Status: "LISTEN"}},
		Coverage:    []model.CoverageItem{{Dimension: model.DimPersistence, Status: model.CoverageDone}},
		Sources: []model.SourceStatus{
			{Dimension: model.DimAccounts, Source: "Get-LocalUser", Status: model.SourceRead},
			{Dimension: model.DimNetwork, Source: "网络连接表", Status: model.SourceRead},
			{Dimension: model.DimPersistence, Source: `root\subscription`, Status: model.SourceRead},
		},
	}
	path := filepath.Join(t.TempDir(), "windows-baseline.txt")
	if err := os.WriteFile(path, []byte(strings.Join(scanpkg.CaptureBaseline(&scan).Lines(), "\r\n")), 0600); err != nil {
		t.Fatal(err)
	}
	clean, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("unchanged", func(t *testing.T) {
		if got := VerifyBaseline(clean, scan); !got.Passed || len(got.Uncompared) != 0 {
			t.Fatalf("clean Windows baseline: %+v", got)
		}
	})
	t.Run("drift", func(t *testing.T) {
		cur := scan
		cur.Accounts = append(slices.Clone(scan.Accounts), model.AccountItem{Username: "new", SID: "S-1-5-21-1002"})
		cur.Persistence = append(slices.Clone(scan.Persistence), model.PersistenceItem{Category: "计划任务", Name: "new"})
		cur.Connections = append(slices.Clone(scan.Connections), model.Connection{LocalPort: 3389, Status: "LISTEN"})
		got := VerifyBaseline(clean, cur)
		if got.Passed || got.AddedCount != 3 || len(got.Added.Accounts) != 1 || len(got.Added.Persistence) != 1 ||
			len(got.Added.ListeningPorts) != 1 || len(got.Uncompared) != 0 {
			t.Fatalf("Windows drift: %+v", got)
		}
	})
	t.Run("SAM access denied still compares Run keys", func(t *testing.T) {
		base := scan
		base.Sources = append(slices.Clone(scan.Sources),
			model.SourceStatus{Dimension: model.DimPersistence, Source: `HKLM\SAM\SAM\Domains\Account\Users (RID/F)`, Status: model.SourceNoPermission},
			model.SourceStatus{Dimension: model.DimPersistence, Source: `HKLM\SAM\SAM\Domains\Account\Users\Names`, Status: model.SourceNoPermission},
			model.SourceStatus{Dimension: model.DimPersistence, Source: `HKLM\...\Run`, Status: model.SourceRead},
		)
		snapshot := scanpkg.CaptureBaseline(&base)
		if !slices.ContainsFunc(snapshot.Fingerprints, func(s string) bool { return strings.HasPrefix(s, "PERSIST|驱动|") }) {
			t.Fatalf("observed persistence not saved: %+v", snapshot.Fingerprints)
		}
		path := filepath.Join(t.TempDir(), "partial.txt")
		if err := os.WriteFile(path, []byte(strings.Join(snapshot.Lines(), "\r\n")), 0600); err != nil {
			t.Fatal(err)
		}
		saved, err := LoadBaseline(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := VerifyBaseline(saved, base); got.Passed || got.AddedCount+got.RemovedCount != 0 ||
			len(got.IncompleteSources) != 2 || len(got.Uncompared) != 1 {
			t.Fatalf("unchanged partial baseline: %+v", got)
		}
		cur := base
		cur.Persistence = []model.PersistenceItem{{Category: "注册表自启", Name: "ExampleRun", Location: `HKLM\...\Run`, Command: "example.exe"}}
		got := VerifyBaseline(saved, cur)
		want := `PERSIST|注册表自启|location=HKLM\...\Run|ExampleRun|example.exe`
		if got.Passed || !slices.Equal(got.Added.Persistence, []string{want}) || len(got.IncompleteSources) != 2 ||
			len(got.Uncompared) != 1 || got.Uncompared[0].Prefix != "PERSIST" || len(got.Removed.Persistence) != 0 {
			t.Fatalf("Run drift with unread SAM: %+v", got)
		}
	})
	t.Run("dynamic listener identity", func(t *testing.T) {
		base := scan
		base.Connections = append(slices.Clone(scan.Connections), model.Connection{LocalPort: 50095, Status: "LISTEN", ProcessName: "svchost.exe", PID: 100})
		snapshot := scanpkg.ParseBaseline(strings.Join(scanpkg.CaptureBaseline(&base).Lines(), "\n"))
		cur := base
		cur.Connections = append(slices.Clone(scan.Connections), model.Connection{LocalPort: 50137, Status: "LISTEN", ProcessName: "SVCHOST.EXE", PID: 108})
		if got := VerifyBaseline(snapshot, cur); !got.Passed || got.AddedCount+got.RemovedCount != 0 {
			t.Fatalf("same owner after port rotation: %+v", got)
		}
		extra := cur
		extra.Connections = append(slices.Clone(cur.Connections),
			model.Connection{LocalPort: 50138, Status: "LISTEN", ProcessName: "SVCHOST.EXE", PID: 108},
		)
		if got := VerifyBaseline(snapshot, extra); got.Passed || !slices.Equal(got.Added.ListeningPorts, []string{"LISTEN|ephemeral|svchost.exe#2"}) || got.RemovedCount != 0 {
			t.Fatalf("additional listener for the same process: %+v", got)
		}
		cur.Connections = append(cur.Connections,
			model.Connection{LocalPort: 55555, Status: "LISTEN", ProcessName: "backdoor.exe"},
			model.Connection{LocalPort: 55556, Status: "LISTEN"},
			model.Connection{LocalPort: 8080, Status: "LISTEN", ProcessName: "server.exe"},
		)
		want := []string{"LISTEN|55556", "LISTEN|8080", "LISTEN|ephemeral|backdoor.exe#1"}
		if got := VerifyBaseline(snapshot, cur); got.Passed || !slices.Equal(got.Added.ListeningPorts, want) || got.RemovedCount != 0 {
			t.Fatalf("new listeners: %+v", got)
		}
	})
	t.Run("remaining high", func(t *testing.T) {
		cur := scan
		cur.Accounts = slices.Clone(scan.Accounts)
		cur.Accounts[0].RiskLevel = model.RiskHigh
		if got := VerifyBaseline(clean, cur); got.Passed || len(got.RemainingHighRisk) != 1 || got.AddedCount != 0 {
			t.Fatalf("Windows High risk: %+v", got)
		}
	})
	t.Run("incomplete", func(t *testing.T) {
		for i := range scan.Sources {
			cur := scan
			cur.Sources = slices.Clone(scan.Sources)
			cur.Sources[i].Status = model.SourceNoPermission
			if got := VerifyBaseline(clean, cur); got.Passed || len(got.IncompleteSources) != 1 ||
				len(got.Uncompared) != 1 || got.AddedCount+got.RemovedCount != 0 {
				t.Fatalf("Windows unread %s: %+v", cur.Sources[i].Source, got)
			}
			if got := VerifyBaseline(scanpkg.CaptureBaseline(&cur), scan); got.Passed || len(got.Uncompared) != 1 {
				t.Fatalf("Windows baseline unread %s: %+v", cur.Sources[i].Source, got)
			}
		}
	})
}
