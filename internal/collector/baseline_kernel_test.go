package collector

import (
	"slices"
	"strings"
	"testing"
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
				KernelModules: []string{"overlay"},
				EbpfInventory: []string{"EBPF|xdp|demo|a1", "EBPF_PIN|/sys/fs/bpf/demo"},
				Sources:       readableBaselineSources(),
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
	empty := ScanResult{Sources: readableBaselineSources()}
	empty.Sources[1].Source = "bpftool prog show"
	empty.Sources[1].Status = SourceNotFound
	empty.Sources[2].Status = SourceNotFound
	current := ScanResult{
		KernelModules: []string{"overlay"},
		EbpfInventory: []string{"EBPF|xdp|demo|a1", "EBPF_PIN|/sys/fs/bpf/demo"},
		Sources:       readableBaselineSources(),
	}
	saved := ParseBaseline(strings.Join(CaptureBaseline(&empty).Lines(), "\r\n"))
	got := CompareBaselines(saved, CaptureBaseline(&current))
	if len(got.Uncompared)+len(got.Removed) != 0 || !slices.Equal(got.Added, BaselineFingerprints(&current)) {
		t.Fatalf("comparison: %+v", got)
	}
}

func TestBaselineUnknownInventoryDoesNotSuppressLegacyDrift(t *testing.T) {
	legacy := ParseBaseline("# an old baseline\nKMOD|partial\nPERSIST|eBPF|程序 7|legacy")
	current := CaptureBaseline(&ScanResult{Sources: readableBaselineSources(), Accounts: []AccountItem{{Username: "new", UID: 12}}})
	got := CompareBaselines(legacy, current)
	if !slices.Equal(got.Added, []string{"ACCT|new|12|"}) || !slices.Equal(got.Removed, []string{"PERSIST|eBPF|程序 7|legacy"}) || len(got.Uncompared) != 3 {
		t.Fatalf("legacy comparison: %+v", got)
	}
}

func TestBaselineDoesNotTrustSourcesFromTimedOutCollector(t *testing.T) {
	r := ScanResult{
		Sources:  readableBaselineSources(),
		Timeouts: []TimedOutPart{{Dimension: DimPersistence, Part: serverForensicsPart}},
	}
	r.Sources[0].Part = "内核模块"
	got := CaptureBaseline(&r).UnreadInventories()
	if len(got) != 3 || got[0].Baseline.State != "未采集" || !strings.Contains(got[1].Baseline.Detail, "超时") || !strings.Contains(got[2].Baseline.Detail, "超时") {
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
