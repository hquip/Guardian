package collector

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
)

func writeLinuxGapFixture(t *testing.T, root, path, text string) {
	t.Helper()
	path = filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0644); err != nil {
		t.Fatal(err)
	}
}

func unknownFixturePackage(string, SourceScope) shared.PkgFileStatus { return shared.PkgUnknown }

func TestAuditKernelModules(t *testing.T) {
	root := t.TempDir()
	for path, text := range map[string]string{
		"proc/modules":            "good 1 0 - Live 0x0\nproc_only 1 0 - Live 0x0\nunsigned 1 0 - Live 0x0\nescaped 1 0 - Live 0x0\nlinked 1 0 - Live 0x0\n",
		"proc/sys/kernel/tainted": "12288\n",
		"sys/good/initstate":      "live\n", "sys/good/taint": "\n",
		"sys/unsigned/initstate": "live\n", "sys/unsigned/taint": "OEF\n",
		"sys/sys_only/initstate": "live\n", "sys/builtin/coresize": "1\n",
		"sys/escaped/initstate": "live\n", "sys/linked/initstate": "live\n",
		"tree/modules.dep":        "kernel/good.ko.zst:\nkernel/unsigned.ko:\n../escaped.ko:\nkernel/linked.ko:\n",
		"tree/kernel/good.ko.zst": "", "outside.ko": "",
	} {
		writeLinuxGapFixture(t, root, path, text)
	}
	if err := os.Symlink(filepath.Join(root, "outside.ko"), filepath.Join(root, "tree/kernel/linked.ko")); err != nil {
		t.Fatal(err)
	}
	tracker := NewSourceTracker()
	src := tracker.Scope(DimPersistence, "内核模块")
	items := auditKernelModules(filepath.Join(root, "proc"), filepath.Join(root, "sys"), filepath.Join(root, "tree"), src, nil, unknownFixturePackage)
	got := make(map[string]string)
	for _, v := range items {
		got[v.Name] = strings.Join(v.RiskReasons, "; ")
	}
	for name, reason := range map[string]string{"proc_only": "不一致", "sys_only": "不一致", "unsigned": "缺失", "escaped": "目录之外", "linked": "目录之外", "内核污染状态": "树外"} {
		if !strings.Contains(got[name], reason) {
			t.Errorf("%s: %q", name, got[name])
		}
	}
	if len(got) != 6 || !strings.Contains(got["unsigned"], "强制加载") {
		t.Fatalf("findings: %+v", got)
	}
	if got := auditKernelModules(filepath.Join(root, "absent"), filepath.Join(root, "sys"), filepath.Join(root, "no-tree"), src, nil, unknownFixturePackage); len(got) != 1 || got[0].Name != "unsigned" {
		t.Fatalf("missing inventories must not create mismatch findings: %+v", got)
	}
}

func TestCollectKernelModuleNames(t *testing.T) {
	root := t.TempDir()
	writeLinuxGapFixture(t, root, "modules", "zeta 1 0 - Live 0x0\nalpha 1 0 - Loading 0x0\nzeta 1 0 - Live 0x0\ninvalid\n")
	writeLinuxGapFixture(t, root, "empty", "")
	tracker := NewSourceTracker()
	src := tracker.Scope(DimPersistence, "内核模块基线")
	if got := collectKernelModuleNames(filepath.Join(root, "modules"), src); strings.Join(got, ",") != "alpha,zeta" {
		t.Fatalf("inventory: %v", got)
	}
	for _, name := range []string{"empty", "missing"} {
		if got := collectKernelModuleNames(filepath.Join(root, name), src); len(got) != 0 {
			t.Fatalf("%s inventory: %v", name, got)
		}
	}
	if got := tracker.List(); len(got) != 3 || got[0].Status != SourceRead || got[0].Count != 2 ||
		got[1].Status != SourceRead || got[2].Status != SourceNotFound {
		t.Fatalf("statuses: %+v", got)
	}
}

func TestCollectEbpfSnapshot(t *testing.T) {
	root := t.TempDir()
	writeLinuxGapFixture(t, root, "pins/nested/object", "")
	tracker := NewSourceTracker()
	src := tracker.Scope(DimPersistence, "eBPF")
	run := func(_ time.Duration, _ string, args ...string) (string, SourceState, string) {
		if args[0] == "-j" {
			return "json not supported", SourceRead, ""
		}
		return "7: kprobe name odd tag abcd gpl\n  pids demo(36)\n8: xdp name cilium_ingress tag foo", SourceRead, ""
	}
	items, inventory := collectEbpfSnapshot(run, filepath.Join(root, "pins"), filepath.Join(root, "proc"), src, unknownFixturePackage)
	if len(items) != 3 || !strings.Contains(items[0].Command, "pids=36(demo)") || items[1].RiskScore != 50 || !strings.HasSuffix(items[2].Location, "nested/object") {
		t.Fatalf("findings: %+v", items)
	}
	if len(inventory) != 3 || inventory[0] != "EBPF|kprobe|odd|abcd" ||
		inventory[1] != "EBPF|xdp|cilium_ingress|foo" || inventory[2] != "EBPF_PIN|"+filepath.Join(root, "pins/nested/object") {
		t.Fatalf("inventory: %v", inventory)
	}
	for _, want := range []SourceState{SourceMissingDep, SourceNoPermission, SourceNotFound} {
		run := func(_ time.Duration, _ string, _ ...string) (string, SourceState, string) {
			if want == SourceNotFound {
				return "[]", SourceRead, ""
			}
			return "", want, "fixture"
		}
		if got, inventory := collectEbpfSnapshot(run, filepath.Join(root, "absent"), filepath.Join(root, "proc"), src, unknownFixturePackage); len(got)+len(inventory) != 0 {
			t.Fatalf("unexpected findings: %+v, inventory: %v", got, inventory)
		}
		if got := tracker.List(); got[len(got)-2].Status != want || got[len(got)-1].Status != SourceNotFound {
			t.Fatalf("statuses: %+v", got)
		}
	}
}

func TestEbpfOwnerEvidenceOverridesNameBaseline(t *testing.T) {
	root := t.TempDir()
	for pid, exe := range map[string]string{"1": "/usr/bin/normal", "2": "/usr/bin/old (deleted)", "3": "/home/ana/trace", "4": "/dev/shm/trace"} {
		dir := filepath.Join(root, pid)
		if err := os.Mkdir(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(exe, filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	run := func(_ time.Duration, _ string, _ ...string) (string, SourceState, string) {
		return `[{"id":1,"type":"xdp","name":"cilium_normal","pids":[{"pid":1},{"pid":99}]},{"id":2,"type":"xdp","name":"cilium_other","pids":[{"pid":2},{"pid":3},{"pid":4}]}]`, SourceRead, ""
	}
	tracker := NewSourceTracker()
	got, inventory := collectEbpfSnapshot(run, filepath.Join(root, "no-pins"), root, tracker.Scope(DimPersistence, "eBPF"), unknownFixturePackage)
	if len(got) != 1 || got[0].Name != "程序 2" || len(got[0].RiskReasons) != 3 {
		t.Fatalf("findings: %+v", got)
	}
	if len(inventory) != 2 {
		t.Fatalf("inventory: %v", inventory)
	}
	if statuses := tracker.List(); len(statuses) < 3 || statuses[len(statuses)-2].Status != SourceRead || statuses[len(statuses)-2].Count != 4 {
		t.Fatalf("statuses: %+v", statuses)
	}
}

func TestEbpfBenignOwnerRestartDoesNotDrift(t *testing.T) {
	root := t.TempDir()
	snapshot := func(id, pid string) ScanResult {
		dir := filepath.Join(root, pid)
		if err := os.Mkdir(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/usr/bin/normal", filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
		run := func(_ time.Duration, _ string, _ ...string) (string, SourceState, string) {
			return `[{"id":` + id + `,"type":"xdp","name":"cilium_normal","tag":"a1","pids":[{"pid":` + pid + ` }]}]`, SourceRead, ""
		}
		items, inventory := collectEbpfSnapshot(run, filepath.Join(root, "no-pins"), root, SourceScope{}, unknownFixturePackage)
		if len(items) != 0 || len(inventory) != 1 || inventory[0] != "EBPF|xdp|cilium_normal|a1" {
			t.Fatalf("findings: %+v, inventory: %v", items, inventory)
		}
		return ScanResult{Persistence: items, EbpfInventory: inventory}
	}
	before, after := snapshot("7", "10"), snapshot("9", "20")
	if got := Diff(before, after); len(got.NewPersist) != 0 {
		t.Fatalf("benign owner restart produced new persistence: %+v", got.NewPersist)
	}
	if added, removed := DiffBaseline(BaselineFingerprints(&before), BaselineFingerprints(&after)); len(added)+len(removed) != 0 {
		t.Fatalf("runtime ID/PID drift: +%q -%q", added, removed)
	}
}

func TestModuleSignerExecutionBudget(t *testing.T) {
	now := time.Unix(0, 0)
	var timeouts []time.Duration
	tracker := NewSourceTracker()
	probe := budgetedModuleSigner(tracker.Scope(DimPersistence, "signers"), 1500*time.Millisecond, true,
		func(timeout time.Duration, file string) (string, SourceState, string) {
			timeouts = append(timeouts, timeout)
			now = now.Add(timeout)
			if file == "first" {
				return "", SourceNoPermission, "cannot read"
			}
			return "Stock signer\n", SourceRead, ""
		}, func() time.Time { return now })
	now = now.Add(time.Hour)
	if _, ok := probe("first"); ok {
		t.Fatal("unreadable signature marked as read")
	}
	now = now.Add(time.Hour)
	if signer, ok := probe("second"); !ok || signer != "Stock signer" {
		t.Fatalf("idle time consumed the signer budget: %q, %v", signer, ok)
	}
	if _, ok := probe("third"); ok || len(timeouts) != 2 || timeouts[0] != time.Second || timeouts[1] != 500*time.Millisecond {
		t.Fatalf("expected only two calls with decreasing timeout: %v", timeouts)
	}
	dbAssertState(t, tracker.List(), "modinfo -F signer first", SourceNoPermission)
	dbAssertState(t, tracker.List(), "modinfo -F signer", SourceHitLimit)
}

func TestAuditKernelModuleSignerEvidence(t *testing.T) {
	root := t.TempDir()
	writeLinuxGapFixture(t, root, "proc/modules", "disk 1 0 - Live 0x0\nsigned 1 0 - Live 0x0\n")
	writeLinuxGapFixture(t, root, "sys/disk/initstate", "live\n")
	writeLinuxGapFixture(t, root, "sys/signed/initstate", "live\n")
	writeLinuxGapFixture(t, root, "tree/modules.dep", "disk.ko:\nsigned.ko:\n")
	writeLinuxGapFixture(t, root, "tree/disk.ko", "")
	writeLinuxGapFixture(t, root, "tree/signed.ko", "")
	for _, tc := range []struct {
		diskSigner, otherSigner string
		ok                      bool
		want                    int
	}{
		{"Vendor", "Vendor", true, 0},
		{"", "Vendor", false, 0},
		{"", "", true, 0},
		{"", "Vendor", true, 1},
	} {
		items := auditKernelModules(filepath.Join(root, "proc"), filepath.Join(root, "sys"), filepath.Join(root, "tree"), SourceScope{}, func(file string) (string, bool) {
			if file == filepath.Join(root, "tree/signed.ko") {
				return tc.otherSigner, true
			}
			if file != filepath.Join(root, "tree/disk.ko") {
				t.Fatalf("unexpected probe: %s", file)
			}
			return tc.diskSigner, tc.ok
		}, unknownFixturePackage)
		if len(items) != tc.want || (tc.want > 0 && (items[0].Name != "disk" || !strings.Contains(strings.Join(items[0].RiskReasons, " "), "磁盘模块没有签名者"))) {
			t.Fatalf("%+v: %+v", tc, items)
		}
	}
	writeLinuxGapFixture(t, root, "sys/disk/taint", "E\n")
	items := auditKernelModules(filepath.Join(root, "proc"), filepath.Join(root, "sys"), filepath.Join(root, "tree"), SourceScope{}, func(string) (string, bool) { return "", true }, unknownFixturePackage)
	if len(items) != 1 || items[0].Name != "disk" || len(items[0].RiskReasons) != 1 || !strings.Contains(items[0].RiskReasons[0], "未签名 (E)") {
		t.Fatalf("taint evidence: %+v", items)
	}
}

func TestAuditKernelModuleTrustedComparison(t *testing.T) {
	root := t.TempDir()
	var proc, dep string
	states := map[string]shared.PkgFileStatus{"stock": shared.PkgVerified, "changed": shared.PkgModified, "local": shared.PkgUnowned, "unknown": shared.PkgUnknown}
	for _, name := range []string{"stock", "changed", "local", "unknown"} {
		proc += name + " 1 0 - Live 0x0\n"
		dep += name + ".ko:\n"
		writeLinuxGapFixture(t, root, "sys/"+name+"/initstate", "live\n")
		writeLinuxGapFixture(t, root, "tree/"+name+".ko", "")
	}
	writeLinuxGapFixture(t, root, "proc/modules", proc)
	writeLinuxGapFixture(t, root, "tree/modules.dep", dep)
	items := auditKernelModules(filepath.Join(root, "proc"), filepath.Join(root, "sys"), filepath.Join(root, "tree"), SourceScope{},
		func(path string) (string, bool) {
			if filepath.Base(path) == "stock.ko" {
				return "Vendor", true
			}
			return "Different signer", true
		},
		func(path string, _ SourceScope) shared.PkgFileStatus {
			return states[strings.TrimSuffix(filepath.Base(path), ".ko")]
		})
	if len(items) != 3 {
		t.Fatalf("unexpected findings: %+v", items)
	}
	for _, item := range items {
		reason := map[string]string{"changed": "软件包校验和不符", "local": "未归属任何系统软件包", "unknown": "签名者未匹配"}[item.Name]
		if reason == "" || item.RiskScore < 60 || !strings.Contains(strings.Join(item.RiskReasons, " "), reason) {
			t.Errorf("missing package or signer evidence: %+v", item)
		}
	}
}

func TestEbpfPackageVerificationIgnoresProgramName(t *testing.T) {
	root := t.TempDir()
	writeLinuxGapFixture(t, root, "stock", "")
	writeLinuxGapFixture(t, root, "not-stock", "")
	for pid, exe := range map[string]string{"1": "stock", "2": "not-stock"} {
		dir := filepath.Join(root, "proc", pid)
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, exe), filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	writeLinuxGapFixture(t, root, "proc/2/fdinfo/3", "prog_tag:\ta2\nprog_id:\t2\n")
	writeLinuxGapFixture(t, root, "proc/2/fdinfo/4", "prog_tag:\twrong-tag\nprog_id:\t3\n")
	run := func(_ time.Duration, _ string, _ ...string) (string, SourceState, string) {
		return `[{"id":1,"type":"lsm","name":"systemd_stock","tag":"a1","pids":[{"pid":1}]},{"id":2,"type":"lsm","name":"systemd_stock","tag":"a2"},{"id":3,"type":"socket_filter","tag":"a3"}]`, SourceRead, ""
	}
	for _, status := range []shared.PkgFileStatus{shared.PkgUnowned, shared.PkgModified} {
		items, inventory := collectEbpfSnapshot(run, filepath.Join(root, "pins"), filepath.Join(root, "proc"), SourceScope{},
			func(path string, _ SourceScope) shared.PkgFileStatus {
				if filepath.Base(path) == "stock" {
					return shared.PkgVerified
				}
				return status
			})
		if len(inventory) != 3 || len(items) != 3 || items[0].RiskScore >= 60 || items[1].RiskScore < 65 || items[2].RiskScore != 30 ||
			!strings.Contains(items[1].Command, "tag=\"a2\"") ||
			!strings.Contains(strings.Join(items[1].RiskReasons, " "), filepath.Join(root, "not-stock")) {
			t.Fatalf("package status %v: %+v, %v", status, items, inventory)
		}
	}
}
