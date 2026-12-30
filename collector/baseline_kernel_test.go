package collector

import (
	"slices"
	"strings"
	"testing"

	"guardian/collector/cloud"
)

func TestBaselineFingerprintsKernelInventory(t *testing.T) {
	r := ScanResult{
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
	if got := BaselineFingerprints(&ScanResult{}); len(got) != 0 {
		t.Fatalf("empty scan produced %q", got)
	}
}

func readableBaselineSources() []SourceStatus {
	return []SourceStatus{
		{Dimension: DimPersistence, Part: kernelBaselinePart, Source: "/proc/modules", Status: SourceRead},
		{Dimension: DimPersistence, Part: "eBPF", Source: "bpftool -j prog show", Status: SourceRead},
		{Dimension: DimPersistence, Part: "eBPF", Source: "/sys/fs/bpf", Status: SourceRead},
		{Dimension: DimAccounts, Source: "/etc/passwd", Status: SourceRead},
		{Dimension: DimNetwork, Source: "网络连接表", Status: SourceRead},
	}
}

func baselinePersistenceCoverage() []CoverageItem {
	return []CoverageItem{{Dimension: DimPersistence, Status: coverageDone}}
}

func TestBaselineCoreInventorySourceGaps(t *testing.T) {
	full := ScanResult{
		Host: HostInfo{OS: "linux"}, Coverage: baselinePersistenceCoverage(), Sources: readableBaselineSources(),
		Accounts: []AccountItem{{Username: "operator"}}, Connections: []Connection{{LocalPort: 22, Status: "LISTEN"}},
		Persistence: []PersistenceItem{{Category: "cron", Name: "job", Command: "true"}},
	}
	for _, tc := range []struct {
		prefix, dimension, source string
		state                     SourceState
	}{
		{"ACCT", DimAccounts, "/etc/passwd", SourceNotFound},
		{"PERSIST", DimPersistence, "/etc/cron.d", SourceNoPermission},
		{"LISTEN", DimNetwork, "网络连接表", SourceHitLimit},
	} {
		t.Run(tc.prefix, func(t *testing.T) {
			partial := full
			partial.Sources = append(readableBaselineSources(), SourceStatus{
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
	full.Coverage = append(full.Coverage, CoverageItem{Dimension: DimNetwork, Status: coverageSkipped})
	if gaps := CaptureBaseline(&full).UnreadInventories(); len(gaps) != 1 || gaps[0].Prefix != "LISTEN" ||
		gaps[0].Baseline.State != coverageSkipped {
		t.Fatalf("skipped listener inventory: %+v", gaps)
	}
}

func TestBaselineUnreadInventoryOnEitherSide(t *testing.T) {
	for _, tc := range []struct {
		prefix string
		index  int
		state  SourceState
	}{
		{"KMOD", 0, SourceHitLimit},
		{"KMOD", 0, SourceNoPermission},
		{"KMOD", 0, SourceNotFound},
		{"EBPF", 1, SourceMissingDep},
		{"EBPF", 1, SourceNoPermission},
		{"EBPF_PIN", 2, SourceHitLimit},
		{"EBPF_PIN", 2, SourceNoPermission},
	} {
		t.Run(tc.prefix+"/"+string(tc.state), func(t *testing.T) {
			r := ScanResult{
				Host:          HostInfo{OS: "linux"},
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
	empty := ScanResult{Host: HostInfo{OS: "linux"}, Sources: readableBaselineSources(), Coverage: baselinePersistenceCoverage()}
	empty.Sources[1].Source = "bpftool prog show"
	empty.Sources[1].Status = SourceNotFound
	empty.Sources[2].Status = SourceNotFound
	current := ScanResult{
		Host:          HostInfo{OS: "linux"},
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
	current := CaptureBaseline(&ScanResult{Host: HostInfo{OS: "linux"}, Sources: readableBaselineSources(), Coverage: baselinePersistenceCoverage(), Accounts: []AccountItem{{Username: "new", UID: 12}}})
	got := CompareBaselines(legacy, current)
	if len(got.Added)+len(got.Removed) != 0 || len(got.Uncompared) != 6 {
		t.Fatalf("legacy comparison: %+v", got)
	}
}

func TestBaselineDoesNotTrustSourcesFromTimedOutCollector(t *testing.T) {
	r := ScanResult{
		Host:     HostInfo{OS: "linux"},
		Sources:  readableBaselineSources(),
		Coverage: baselinePersistenceCoverage(),
		Timeouts: []TimedOutPart{{Dimension: DimPersistence, Part: serverForensicsPart}},
	}
	r.Sources[0].Part = "内核模块"
	got := CaptureBaseline(&r).UnreadInventories()
	if len(got) != 4 || got[0].Prefix != "PERSIST" || got[1].Baseline.State != "未采集" ||
		!strings.Contains(got[2].Baseline.Detail, "超时") || !strings.Contains(got[3].Baseline.Detail, "超时") {
		t.Fatalf("unread inventories: %+v", got)
	}
}

func TestDiffBaselineKernelInventory(t *testing.T) {
	clean := ScanResult{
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
	r := ScanResult{
		EbpfInventory: []string{"EBPF|xdp|odd|a1", "EBPF_PIN|/sys/fs/bpf/prog"},
		Persistence: []PersistenceItem{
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
	scan := ScanResult{
		Host:        HostInfo{OS: "linux"},
		Coverage:    baselinePersistenceCoverage(),
		Sources:     readableBaselineSources(),
		Persistence: []PersistenceItem{{Category: "cron", Name: "backup", Command: "/bin/backup"}},
	}
	clean := CaptureBaseline(&scan)
	if len(clean.Fingerprints) != 1 {
		t.Fatalf("expected one local fingerprint, got %q", clean.Fingerprints)
	}
	for _, state := range []SourceState{SourceHitLimit, SourceMissingDep} {
		t.Run(string(state), func(t *testing.T) {
			const endpoint = "http://169.254.169.254/latest/meta-data/"
			current := scan
			current.Sources = append(current.Sources, SourceStatus{
				Dimension: DimPersistence, Part: cloud.PartIMDS, Source: endpoint, Status: state,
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
	scan.Timeouts = []TimedOutPart{{Dimension: DimPersistence, Part: cloud.PartIMDS}}
	if got := CaptureBaseline(&scan); len(got.UnreadInventories()) != 1 || got.UnreadInventories()[0].Prefix != cloudIMDSFlag ||
		!slices.Equal(got.Fingerprints, clean.Fingerprints) {
		t.Fatalf("IMDS part timeout affected local inventory: %q; %+v", got.Fingerprints, got.UnreadInventories())
	}
}

func TestBaselineIMDSGapDoesNotReportFindingRemoved(t *testing.T) {
	const endpoint = "http://169.254.169.254/latest/meta-data/"
	previous := ScanResult{
		Host:          HostInfo{OS: "linux"},
		Coverage:      baselinePersistenceCoverage(),
		Sources:       readableBaselineSources(),
		EnabledProbes: []string{cloudIMDSFlag},
		Persistence: []PersistenceItem{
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
		state   SourceState
		removed []string
		gaps    int
	}{
		{"timeout", SourceHitLimit, []string{local}, 1},
		{"read", SourceRead, saved.Fingerprints, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current.Sources = append(readableBaselineSources(), SourceStatus{
				Dimension: DimPersistence, Part: cloud.PartIMDS, Source: endpoint, Status: tc.state,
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
			scan := ScanResult{
				Host:          HostInfo{OS: "linux"},
				Coverage:      baselinePersistenceCoverage(),
				EnabledProbes: []string{cloudIMDSFlag},
				Sources: append(readableBaselineSources(),
					SourceStatus{Dimension: DimPersistence, Part: cloud.PartIMDS, Source: reachable, Status: SourceRead},
					SourceStatus{Dimension: DimPersistence, Part: cloud.PartIMDS, Source: unreachable, Status: SourceMissingDep}),
			}
			saved := ParseBaseline(strings.Join(CaptureBaseline(&scan).Lines(), "\n"))
			scan.Persistence = []PersistenceItem{{Category: cloud.PartIMDS, Name: "IMDSv1 仍开放", Location: reachable}}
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
	scan := ScanResult{Host: HostInfo{OS: "linux"}, Coverage: baselinePersistenceCoverage(), Sources: readableBaselineSources()}
	current := CaptureBaseline(&scan)
	saved := ParseBaseline(strings.Join(append(current.Lines(), imdsPersistencePrefix+"IMDSv1 仍开放|legacy"), "\n"))
	got := CompareBaselines(saved, current)
	if len(got.Added)+len(got.Removed) != 0 || len(got.Uncompared) != 1 || got.Uncompared[0].Prefix != cloudIMDSFlag {
		t.Fatalf("endpointless fingerprint compared as drift: %+v", got)
	}
}

func TestBaselineWindowsInventoriesAreNotApplicable(t *testing.T) {
	r := ScanResult{Host: HostInfo{OS: "windows"}, Coverage: baselinePersistenceCoverage(), Sources: []SourceStatus{
		{Dimension: DimAccounts, Source: "Get-LocalUser", Status: SourceRead},
		{Dimension: DimNetwork, Source: "网络连接表", Status: SourceRead},
	}}
	b := CaptureBaseline(&r)
	lines := b.Lines()
	if len(b.UnreadInventories()) != 0 || !slices.Equal(lines, []string{baselineNonLinux, baselineReadHeader + "ACCT", baselineReadHeader + "PERSIST", baselineReadHeader + "LISTEN"}) {
		t.Fatalf("Windows baseline reported Linux inventory status: %q", lines)
	}
	saved := ParseBaseline(strings.Join(lines, "\r\n"))
	if len(saved.UnreadInventories()) != 0 {
		t.Fatalf("parsed Windows baseline reported unread inventories: %+v", saved.UnreadInventories())
	}
	r.Accounts = []AccountItem{{Username: "new", UID: 12}}
	got := CompareBaselines(saved, CaptureBaseline(&r))
	if len(got.Uncompared)+len(got.Removed) != 0 || !slices.Equal(got.Added, []string{"ACCT|new|12|"}) {
		t.Fatalf("Windows baseline comparison: %+v", got)
	}
	linux := CaptureBaseline(&ScanResult{
		Host: HostInfo{OS: "linux"}, Sources: readableBaselineSources(), Coverage: baselinePersistenceCoverage(), KernelModules: []string{"overlay"},
	})
	mixed := CompareBaselines(saved, linux)
	if len(mixed.Added)+len(mixed.Removed) != 0 || len(mixed.Uncompared) != 3 || mixed.Uncompared[0].Baseline.State != "不适用" {
		t.Fatalf("cross-platform baseline comparison: %+v", mixed)
	}
}

func TestBaselineUnreadEbpfSuppressesPersistenceDrift(t *testing.T) {
	r := ScanResult{
		Host:     HostInfo{OS: "linux"},
		Sources:  readableBaselineSources(),
		Coverage: baselinePersistenceCoverage(),
		Persistence: []PersistenceItem{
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
			partial.Sources[i+1].Status = SourceNoPermission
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

func TestBaselineFlaggedEbpfReloadDoesNotDrift(t *testing.T) {
	const summary = "PERSIST|eBPF|程序清单|id=7 pids=20"
	uid, gpl := 0, true
	before := ebpfProgram{
		ID: 7, Type: "xdp", Name: `odd "name"`, Tag: "a1", UID: &uid, GPLCompatible: &gpl,
		PIDs: []ebpfPID{{PID: 20, Comm: "old process"}},
	}
	after := before
	after.ID = 42
	after.PIDs = []ebpfPID{{PID: 99, Comm: "new process"}, {PID: 100, Comm: "other"}}
	fingerprints := func(p ebpfProgram, name string) []string {
		return BaselineFingerprints(&ScanResult{Persistence: []PersistenceItem{
			{Category: "eBPF", Name: name, Command: p.describe(), RiskScore: 35},
			{Category: "eBPF", Name: "程序清单", Command: "id=7 pids=20"},
		}})
	}
	old := fingerprints(before, "程序 7")
	now := fingerprints(after, "程序 42")
	if len(old) != 2 || !slices.Contains(old, summary) || !slices.Equal(old, now) {
		t.Fatalf("reload changed fingerprints: old %q, now %q", old, now)
	}
	if added, removed := DiffBaseline(old, now); len(added)+len(removed) != 0 {
		t.Fatalf("reload drift: +%q -%q", added, removed)
	}
	after.Tag = "b2"
	if added, removed := DiffBaseline(old, fingerprints(after, "程序 42")); len(added) != 1 || len(removed) != 1 {
		t.Fatalf("tag change drift: +%q -%q", added, removed)
	}
}
