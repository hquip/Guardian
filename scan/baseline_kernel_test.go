package scan

import (
	"slices"
	"strings"
	"testing"

	"guardian/collector/cloud"
	"guardian/collector/host"
	"guardian/model"
)

func TestBaselineFingerprintsKernelInventory(t *testing.T) {
	r := model.ScanResult{
		Host:          model.HostInfo{OS: "linux"},
		KernelModules: []string{"overlay", "nf_tables", "overlay", ""},
		EbpfInventory: []string{
			"EBPF|xdp|cilium_net|deadbeef", "EBPF|xdp|cilium_net|deadbeef",
			"EBPF|tracing||1234", "EBPF_PIN|/sys/fs/bpf/net%7Ctrace%0Alog", "",
		},
	}
	want := []string{"EBPF_PIN|/sys/fs/bpf/net%7Ctrace%0Alog", "EBPF|tracing||1234", "EBPF|xdp|cilium_net|deadbeef", "KMOD|nf_tables", "KMOD|overlay"}
	if got := BaselineFingerprints(&r); !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := BaselineFingerprints(&model.ScanResult{}); len(got) != 0 {
		t.Fatalf("empty scan produced %q", got)
	}
}

func readableBaselineSources() []model.SourceStatus {
	return []model.SourceStatus{
		{Dimension: model.DimPersistence, Part: host.KernelBaselinePart, Source: "/proc/modules", Status: model.SourceRead},
		{Dimension: model.DimPersistence, Part: "eBPF", Source: "bpftool -j prog show", Status: model.SourceRead},
		{Dimension: model.DimPersistence, Part: "eBPF", Source: "/sys/fs/bpf", Status: model.SourceRead},
		{Dimension: model.DimAccounts, Source: "/etc/passwd", Status: model.SourceRead},
		{Dimension: model.DimNetwork, Source: "网络连接表", Status: model.SourceRead},
	}
}

func baselinePersistenceCoverage() []model.CoverageItem {
	return []model.CoverageItem{{Dimension: model.DimPersistence, Status: model.CoverageDone}}
}

func TestBaselineWebshellLimitDoesNotHideStartupDrift(t *testing.T) {
	full := model.ScanResult{
		Host: model.HostInfo{OS: "windows"},
		Coverage: append(baselinePersistenceCoverage(), model.CoverageItem{Dimension: model.DimAccounts, Status: model.CoverageDone},
			model.CoverageItem{Dimension: model.DimNetwork, Status: model.CoverageDone}),
		Sources: []model.SourceStatus{
			{Dimension: model.DimAccounts, Source: "Get-LocalUser", Status: model.SourceRead},
			{Dimension: model.DimNetwork, Source: "网络连接表", Status: model.SourceRead},
		},
		Persistence: []model.PersistenceItem{
			{Category: "自启服务", Name: "old-service", Command: "old.exe"},
			{Category: "Webshell", Name: "old.aspx"},
		},
	}
	partial := full
	partial.Coverage = slices.Clone(full.Coverage)
	partial.Coverage[0].Status = model.CoveragePartial
	partial.Sources = append(slices.Clone(full.Sources), model.SourceStatus{
		Dimension: model.DimPersistence, Part: "Webshell 扫描", Source: "old.aspx", Status: model.SourceHitLimit,
	})
	partial.Persistence = []model.PersistenceItem{
		{Category: "注册表自启", Name: "new-entry", Command: "new.exe"},
		{Category: "Webshell", Name: "new.aspx"},
	}
	for _, pair := range [][2]model.ScanResult{{full, partial}, {partial, full}} {
		saved := ParseBaseline(strings.Join(CaptureBaseline(&pair[0]).Lines(), "\n"))
		got := CompareBaselines(saved, CaptureBaseline(&pair[1]))
		wantRemoved, wantAdded := "PERSIST|自启服务|old-service|old.exe", "PERSIST|注册表自启|new-entry|new.exe"
		if pair[0].Coverage[0].Status == model.CoveragePartial {
			wantRemoved, wantAdded = wantAdded, wantRemoved
		}
		if !slices.Equal(got.Added, []string{wantAdded}) || !slices.Equal(got.Removed, []string{wantRemoved}) ||
			len(got.Uncompared) != 1 || got.Uncompared[0].Prefix != "PERSIST Webshell" {
			t.Fatalf("Webshell cap must not hide startup drift or produce a Webshell diff: %+v", got)
		}
	}
}

func TestBaselineCoreInventorySourceGaps(t *testing.T) {
	full := model.ScanResult{
		Host: model.HostInfo{OS: "linux"}, Coverage: baselinePersistenceCoverage(), Sources: readableBaselineSources(),
		Accounts: []model.AccountItem{{Username: "operator"}}, Connections: []model.Connection{{LocalPort: 22, Status: "LISTEN"}},
		Persistence: []model.PersistenceItem{{Category: "cron", Name: "job", Command: "true"}},
	}
	for _, tc := range []struct {
		prefix, dimension, source string
		state                     model.SourceState
	}{
		{"ACCT", model.DimAccounts, "/etc/passwd", model.SourceNotFound},
		{"PERSIST", model.DimPersistence, "/etc/cron.d", model.SourceNoPermission},
		{"LISTEN", model.DimNetwork, "网络连接表", model.SourceHitLimit},
	} {
		t.Run(tc.prefix, func(t *testing.T) {
			partial := full
			partial.Sources = append(readableBaselineSources(), model.SourceStatus{
				Dimension: tc.dimension, Source: tc.source, Status: tc.state,
			})
			readable, unread := CaptureBaseline(&full), CaptureBaseline(&partial)
			for i, pair := range [][2]BaselineSnapshot{{unread, readable}, {readable, unread}, {unread, unread}} {
				diff := CompareBaselines(ParseBaseline(strings.Join(pair[0].Lines(), "\n")), pair[1])
				if len(diff.Added)+len(diff.Removed) != 0 || len(diff.Uncompared) != 1 ||
					diff.Uncompared[0].Prefix != tc.prefix ||
					(diff.Uncompared[0].Baseline.State == string(tc.state)) != (i != 1) ||
					(diff.Uncompared[0].Current.State == string(tc.state)) != (i != 0) {
					t.Fatalf("comparison: %+v", diff)
				}
			}
		})
	}
	full.Coverage = append(full.Coverage, model.CoverageItem{Dimension: model.DimNetwork, Status: model.CoverageSkipped})
	if gaps := CaptureBaseline(&full).UnreadInventories(); len(gaps) != 1 || gaps[0].Prefix != "LISTEN" ||
		gaps[0].Baseline.State != model.CoverageSkipped {
		t.Fatalf("skipped listener inventory: %+v", gaps)
	}
}

func TestBaselineUnreadInventoryOnEitherSide(t *testing.T) {
	for _, tc := range []struct {
		prefix string
		index  int
		state  model.SourceState
	}{
		{"KMOD", 0, model.SourceHitLimit},
		{"KMOD", 0, model.SourceNoPermission},
		{"KMOD", 0, model.SourceNotFound},
		{"EBPF", 1, model.SourceMissingDep},
		{"EBPF", 1, model.SourceNoPermission},
		{"EBPF_PIN", 2, model.SourceHitLimit},
		{"EBPF_PIN", 2, model.SourceNoPermission},
	} {
		t.Run(tc.prefix+"/"+string(tc.state), func(t *testing.T) {
			r := model.ScanResult{
				Host:          model.HostInfo{OS: "linux"},
				KernelModules: []string{"overlay"},
				EbpfInventory: []string{"EBPF|xdp|demo|a1", "EBPF_PIN|/sys/fs/bpf/demo"},
				Sources:       readableBaselineSources(),
				Coverage:      baselinePersistenceCoverage(),
			}
			readable := CaptureBaseline(&r)
			const detail = "failed | inventory\nexample"
			r.Sources[tc.index].Status = tc.state
			r.Sources[tc.index].Detail = detail
			unread := CaptureBaseline(&r)
			saved := strings.Join(unread.Lines(), "\n")
			if !strings.Contains(saved, "# GUARDIAN_UNREAD|"+tc.prefix+"|"+string(tc.state)+"|") ||
				len(unread.Fingerprints) != len(readable.Fingerprints)-1 ||
				slices.ContainsFunc(unread.Fingerprints, func(fp string) bool { return strings.HasPrefix(fp, tc.prefix+"|") }) {
				t.Fatalf("saved partial inventory: %q", saved)
			}
			reread := ParseBaseline(saved)
			issue := BaselineInventoryIssue{string(tc.state), detail}
			for _, v := range []struct {
				old, current BaselineSnapshot
				want         BaselineInventoryGap
			}{
				{reread, readable, BaselineInventoryGap{Prefix: tc.prefix, Baseline: issue}},
				{ParseBaseline(strings.Join(readable.Lines(), "\n")), unread, BaselineInventoryGap{Prefix: tc.prefix, Current: issue}},
				{reread, unread, BaselineInventoryGap{Prefix: tc.prefix, Baseline: issue, Current: issue}},
			} {
				got := CompareBaselines(v.old, v.current)
				if len(got.Added)+len(got.Removed) != 0 || !slices.Equal(got.Uncompared, []BaselineInventoryGap{v.want}) {
					t.Fatalf("comparison: %+v; want gap %+v", got, v.want)
				}
			}
		})
	}
}

func TestBaselineReadableEmptyInventoryDetectsDrift(t *testing.T) {
	empty := model.ScanResult{Host: model.HostInfo{OS: "linux"}, Sources: readableBaselineSources(), Coverage: baselinePersistenceCoverage()}
	empty.Sources[1].Source = "bpftool prog show"
	empty.Sources[1].Status = model.SourceNotFound
	empty.Sources[2].Status = model.SourceNotFound
	current := model.ScanResult{
		Host:          model.HostInfo{OS: "linux"},
		KernelModules: []string{"overlay"},
		EbpfInventory: []string{"EBPF|xdp|demo|a1", "EBPF_PIN|/sys/fs/bpf/demo"},
		Sources:       readableBaselineSources(),
		Coverage:      baselinePersistenceCoverage(),
	}
	saved := ParseBaseline(strings.Join(CaptureBaseline(&empty).Lines(), "\r\n"))
	got := CompareBaselines(saved, CaptureBaseline(&current))
	if len(got.Uncompared)+len(got.Removed) != 0 || !slices.Equal(got.Added, BaselineFingerprints(&current)) {
		t.Fatalf("comparison: %+v", got)
	}
}

func TestBaselineLegacyFileDoesNotAssertReadability(t *testing.T) {
	legacy := ParseBaseline("# an old baseline\nKMOD|partial\nPERSIST|eBPF|程序 7|legacy\nLISTEN|22")
	current := CaptureBaseline(&model.ScanResult{Host: model.HostInfo{OS: "linux"}, Sources: readableBaselineSources(), Coverage: baselinePersistenceCoverage(), Accounts: []model.AccountItem{{Username: "new", UID: 12}}})
	got := CompareBaselines(legacy, current)
	if len(got.Added)+len(got.Removed) != 0 || len(got.Uncompared) != 6 {
		t.Fatalf("legacy comparison: %+v", got)
	}
}

func TestBaselineDoesNotTrustSourcesFromTimedOutCollector(t *testing.T) {
	r := model.ScanResult{
		Host:     model.HostInfo{OS: "linux"},
		Sources:  readableBaselineSources(),
		Coverage: baselinePersistenceCoverage(),
		Timeouts: []model.TimedOutPart{{Dimension: model.DimPersistence, Part: serverForensicsPart}},
	}
	r.Sources[0].Part = "内核模块"
	got := CaptureBaseline(&r).UnreadInventories()
	if len(got) != 4 || got[0].Prefix != "PERSIST" || got[1].Baseline.State != "未采集" ||
		!strings.Contains(got[2].Baseline.Detail, "超时") || !strings.Contains(got[3].Baseline.Detail, "超时") {
		t.Fatalf("unread inventories: %+v", got)
	}
}

func TestDiffBaselineKernelInventory(t *testing.T) {
	clean := model.ScanResult{
		Host:          model.HostInfo{OS: "linux"},
		KernelModules: []string{"overlay"},
		EbpfInventory: []string{"EBPF|xdp|cilium_net|a1"},
	}
	current := clean
	base := BaselineFingerprints(&clean)
	current.KernelModules = []string{"overlay", "nf_tables"}
	current.EbpfInventory = []string{"EBPF|xdp|cilium_net|a2", "EBPF|tracing|new_prog|b1"}
	added, removed := DiffBaseline(base, BaselineFingerprints(&current))
	if !slices.Equal(added, []string{"EBPF|tracing|new_prog|b1", "EBPF|xdp|cilium_net|a2", "KMOD|nf_tables"}) ||
		!slices.Equal(removed, []string{"EBPF|xdp|cilium_net|a1"}) {
		t.Fatalf("inventory drift: +%q -%q", added, removed)
	}
}

func TestBaselinePreservesLegacyEbpfFindings(t *testing.T) {
	command := `id=7 type=xdp name="odd" tag="a1" pids=7(test)`
	r := model.ScanResult{
		Host:          model.HostInfo{OS: "linux"},
		EbpfInventory: []string{"EBPF|xdp|odd|a1", "EBPF_PIN|/sys/fs/bpf/prog"},
		Persistence: []model.PersistenceItem{
			{Category: "eBPF", Name: "程序 7", Command: command, RiskScore: 35},
			{Category: "eBPF", Name: "pinned 对象", Command: "/sys/fs/bpf/prog", RiskScore: 20},
		},
	}
	legacy := []string{"PERSIST|eBPF|程序 7|" + command, "PERSIST|eBPF|pinned 对象|/sys/fs/bpf/prog"}
	added, removed := DiffBaseline(legacy, BaselineFingerprints(&r))
	if len(removed) != 0 || !slices.Equal(added, []string{"EBPF_PIN|/sys/fs/bpf/prog", "EBPF|xdp|odd|a1"}) {
		t.Fatalf("legacy drift: +%q -%q", added, removed)
	}
}

func TestBaselinePreservesLocalPersistenceWithIncompleteIMDS(t *testing.T) {
	scan := model.ScanResult{
		Host:        model.HostInfo{OS: "linux"},
		Coverage:    baselinePersistenceCoverage(),
		Sources:     readableBaselineSources(),
		Persistence: []model.PersistenceItem{{Category: "cron", Name: "backup", Command: "/bin/backup"}},
	}
	clean := CaptureBaseline(&scan)
	if len(clean.Fingerprints) != 1 {
		t.Fatalf("expected one local fingerprint, got %q", clean.Fingerprints)
	}
	for _, state := range []model.SourceState{model.SourceHitLimit, model.SourceMissingDep} {
		t.Run(string(state), func(t *testing.T) {
			const endpoint = "http://169.254.169.254/latest/meta-data/"
			current := scan
			current.Sources = append(current.Sources, model.SourceStatus{
				Dimension: model.DimPersistence, Part: cloud.PartIMDS, Source: endpoint, Status: state,
			})
			saved := CaptureBaseline(&current)
			gaps := saved.UnreadInventories()
			if len(gaps) != 1 || gaps[0].Prefix != imdsEndpointKey(endpoint) || gaps[0].Baseline.State != string(state) ||
				!slices.Equal(saved.Fingerprints, clean.Fingerprints) {
				t.Fatalf("IMDS affected local inventory: %q; %+v", saved.Fingerprints, saved.UnreadInventories())
			}
			reloaded := ParseBaseline(strings.Join(saved.Lines(), "\n"))
			if diff := CompareBaselines(clean, reloaded); len(diff.Uncompared) != 1 || diff.Uncompared[0].Prefix != imdsEndpointKey(endpoint) ||
				len(diff.Added)+len(diff.Removed) != 0 {
				t.Fatalf("expected only an IMDS coverage gap: %+v", diff)
			}
			if gaps := current.IncompleteSources(); len(gaps) != 1 || gaps[0].Status != state {
				t.Fatalf("IMDS source gap was lost: %+v", gaps)
			}
		})
	}
	scan.Timeouts = []model.TimedOutPart{{Dimension: model.DimPersistence, Part: cloud.PartIMDS}}
	if got := CaptureBaseline(&scan); len(got.UnreadInventories()) != 1 || got.UnreadInventories()[0].Prefix != cloudIMDSFlag ||
		!slices.Equal(got.Fingerprints, clean.Fingerprints) {
		t.Fatalf("IMDS part timeout affected local inventory: %q; %+v", got.Fingerprints, got.UnreadInventories())
	}
}

func TestBaselineIMDSGapDoesNotReportFindingRemoved(t *testing.T) {
	const endpoint = "http://169.254.169.254/latest/meta-data/"
	previous := model.ScanResult{
		Host:          model.HostInfo{OS: "linux"},
		Coverage:      baselinePersistenceCoverage(),
		Sources:       readableBaselineSources(),
		EnabledProbes: []string{cloudIMDSFlag},
		Persistence: []model.PersistenceItem{
			{Category: cloud.PartIMDS, Name: "IMDSv1 仍开放", Location: endpoint},
			{Category: "cron", Name: "backup", Command: "/bin/backup"},
		},
	}
	saved := ParseBaseline(strings.Join(CaptureBaseline(&previous).Lines(), "\n"))
	current := previous
	current.Persistence = nil
	const local = "PERSIST|cron|backup|/bin/backup"
	for _, tc := range []struct {
		name    string
		state   model.SourceState
		removed []string
		gaps    int
	}{
		{"timeout", model.SourceHitLimit, []string{local}, 1},
		{"read", model.SourceRead, saved.Fingerprints, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current.Sources = append(readableBaselineSources(), model.SourceStatus{
				Dimension: model.DimPersistence, Part: cloud.PartIMDS, Source: endpoint, Status: tc.state,
			})
			got := CompareBaselines(saved, CaptureBaseline(&current))
			if !slices.Equal(got.Removed, tc.removed) || len(got.Added) != 0 || len(got.Uncompared) != tc.gaps ||
				(tc.gaps != 0 && got.Uncompared[0].Prefix != imdsEndpointKey(endpoint)) {
				t.Fatalf("unexpected comparison: %+v", got)
			}
		})
	}
}

func TestBaselineIMDSGapPreservesOtherEndpoint(t *testing.T) {
	const aws = "http://169.254.169.254/latest/meta-data/"
	const aliyun = "http://100.100.100.200/latest/meta-data/"
	for _, pair := range [][2]string{{aws, aliyun}, {aliyun, aws}} {
		reachable, unreachable := pair[0], pair[1]
		t.Run(reachable, func(t *testing.T) {
			scan := model.ScanResult{
				Host:          model.HostInfo{OS: "linux"},
				Coverage:      baselinePersistenceCoverage(),
				EnabledProbes: []string{cloudIMDSFlag},
				Sources: append(readableBaselineSources(),
					model.SourceStatus{Dimension: model.DimPersistence, Part: cloud.PartIMDS, Source: reachable, Status: model.SourceRead},
					model.SourceStatus{Dimension: model.DimPersistence, Part: cloud.PartIMDS, Source: unreachable, Status: model.SourceMissingDep}),
			}
			saved := ParseBaseline(strings.Join(CaptureBaseline(&scan).Lines(), "\n"))
			scan.Persistence = []model.PersistenceItem{{Category: cloud.PartIMDS, Name: "IMDSv1 仍开放", Location: reachable}}
			current := ParseBaseline(strings.Join(CaptureBaseline(&scan).Lines(), "\n"))
			want := []string{imdsPersistencePrefix + "endpoint=" + reachable + "|IMDSv1 仍开放|"}
			if !slices.Equal(current.Fingerprints, want) {
				t.Fatalf("lost the confirmed finding: %q, want %q", current.Fingerprints, want)
			}
			diff := CompareBaselines(saved, current)
			if !slices.Equal(diff.Added, want) || len(diff.Removed) != 0 || len(diff.Uncompared) != 1 ||
				diff.Uncompared[0].Prefix != imdsEndpointKey(unreachable) {
				t.Fatalf("expected one confirmed finding and a gap for the other endpoint: %+v", diff)
			}
		})
	}
}

func TestBaselineIMDSLegacyFingerprintRequiresRecapture(t *testing.T) {
	scan := model.ScanResult{Host: model.HostInfo{OS: "linux"}, Coverage: baselinePersistenceCoverage(), Sources: readableBaselineSources()}
	current := CaptureBaseline(&scan)
	saved := ParseBaseline(strings.Join(append(current.Lines(), imdsPersistencePrefix+"IMDSv1 仍开放|legacy"), "\n"))
	got := CompareBaselines(saved, current)
	if len(got.Added)+len(got.Removed) != 0 || len(got.Uncompared) != 1 || got.Uncompared[0].Prefix != cloudIMDSFlag {
		t.Fatalf("endpointless fingerprint compared as drift: %+v", got)
	}
}

func TestBaselineWindowsInventoriesAreNotApplicable(t *testing.T) {
	r := model.ScanResult{Host: model.HostInfo{OS: "windows"}, Coverage: baselinePersistenceCoverage(), Sources: []model.SourceStatus{
		{Dimension: model.DimAccounts, Source: "Get-LocalUser", Status: model.SourceRead},
		{Dimension: model.DimNetwork, Source: "网络连接表", Status: model.SourceRead},
	}}
	b := CaptureBaseline(&r)
	lines := b.Lines()
	if len(b.UnreadInventories()) != 0 || !slices.Equal(lines, []string{baselineNonLinux, baselineWindows, baselineReadHeader + "ACCT", baselineReadHeader + "PERSIST", baselineReadHeader + "LISTEN"}) {
		t.Fatalf("Windows baseline reported Linux inventory status: %q", lines)
	}
	saved := ParseBaseline(strings.Join(lines, "\r\n"))
	if len(saved.UnreadInventories()) != 0 {
		t.Fatalf("parsed Windows baseline reported unread inventories: %+v", saved.UnreadInventories())
	}
	r.Accounts = []model.AccountItem{{Username: "new", UID: 12}}
	got := CompareBaselines(saved, CaptureBaseline(&r))
	if len(got.Uncompared)+len(got.Removed) != 0 || !slices.Equal(got.Added, []string{"ACCT|new|12|admin=false"}) {
		t.Fatalf("Windows baseline comparison: %+v", got)
	}
	linux := CaptureBaseline(&model.ScanResult{
		Host: model.HostInfo{OS: "linux"}, Sources: readableBaselineSources(), Coverage: baselinePersistenceCoverage(), KernelModules: []string{"overlay"},
	})
	mixed := CompareBaselines(saved, linux)
	if len(mixed.Added)+len(mixed.Removed) != 0 || len(mixed.Uncompared) != 3 || mixed.Uncompared[0].Baseline.State != "不适用" {
		t.Fatalf("cross-platform baseline comparison: %+v", mixed)
	}
}

func TestBaselineUnreadEbpfSuppressesPersistenceDrift(t *testing.T) {
	r := model.ScanResult{
		Host:     model.HostInfo{OS: "linux"},
		Sources:  readableBaselineSources(),
		Coverage: baselinePersistenceCoverage(),
		Persistence: []model.PersistenceItem{
			{Category: "eBPF", Name: "程序 7", Command: `id=7 type=xdp name="odd" tag="a1"`},
			{Category: "eBPF", Name: "pinned 对象", Command: "/sys/fs/bpf/prog"},
			{Category: "cron", Name: "job", Command: "true"},
		},
	}
	readable := CaptureBaseline(&r)
	if len(readable.Fingerprints) != 3 {
		t.Fatalf("complete baseline lost persistence: %q", readable.Fingerprints)
	}
	for i, prefix := range []string{"EBPF", "EBPF_PIN"} {
		t.Run(prefix, func(t *testing.T) {
			partial := r
			partial.Sources = readableBaselineSources()
			partial.Sources[i+1].Status = model.SourceNoPermission
			unread := CaptureBaseline(&partial)
			if !slices.Equal(unread.Fingerprints, []string{"PERSIST|cron|job|true"}) {
				t.Fatalf("partial baseline fingerprints: %q", unread.Fingerprints)
			}
			for _, pair := range [][2]BaselineSnapshot{{readable, unread}, {unread, readable}} {
				saved := ParseBaseline(strings.Join(pair[0].Lines(), "\n"))
				got := CompareBaselines(saved, pair[1])
				if len(got.Added)+len(got.Removed) != 0 || len(got.Uncompared) != 1 || got.Uncompared[0].Prefix != prefix {
					t.Fatalf("partial baseline comparison: %+v", got)
				}
			}
		})
	}
}
