package collector

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
	items := auditKernelModules(filepath.Join(root, "proc"), filepath.Join(root, "sys"), filepath.Join(root, "tree"), src, nil)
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
	if got := auditKernelModules(filepath.Join(root, "absent"), filepath.Join(root, "sys"), filepath.Join(root, "no-tree"), src, nil); len(got) != 1 || got[0].Name != "unsigned" {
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
	items := collectEbpfSnapshot(run, filepath.Join(root, "pins"), filepath.Join(root, "proc"), src)
	if len(items) != 3 || !strings.Contains(items[0].Command, "pids=36(demo)") || items[1].RiskScore != 0 || !strings.HasSuffix(items[2].Location, "nested/object") {
		t.Fatalf("findings: %+v", items)
	}
	if got := BaselineFingerprints(&ScanResult{Persistence: items}); len(got) != 3 || !strings.Contains(strings.Join(got, "\n"), "EBPF|xdp|cilium_ingress|foo") {
		t.Fatalf("inventory missed unflagged program: %v", got)
	}
	for _, want := range []SourceState{SourceMissingDep, SourceNoPermission, SourceNotFound} {
		run := func(_ time.Duration, _ string, _ ...string) (string, SourceState, string) {
			if want == SourceNotFound {
				return "[]", SourceRead, ""
			}
			return "", want, "fixture"
		}
		if got := collectEbpfSnapshot(run, filepath.Join(root, "absent"), filepath.Join(root, "proc"), src); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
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
	got := collectEbpfSnapshot(run, filepath.Join(root, "no-pins"), root, tracker.Scope(DimPersistence, "eBPF"))
	if len(got) != 2 || got[0].Name != "程序 1" || got[0].RiskScore != 0 || got[1].Name != "程序 2" || len(got[1].RiskReasons) != 3 {
		t.Fatalf("findings: %+v", got)
	}
	if statuses := tracker.List(); len(statuses) != 3 || statuses[1].Status != SourceRead || statuses[1].Count != 4 {
		t.Fatalf("statuses: %+v", statuses)
	}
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
		})
		if len(items) != tc.want || (tc.want > 0 && (items[0].Name != "disk" || !strings.Contains(strings.Join(items[0].RiskReasons, " "), "磁盘模块没有签名者"))) {
			t.Fatalf("%+v: %+v", tc, items)
		}
	}
	writeLinuxGapFixture(t, root, "sys/disk/taint", "E\n")
	items := auditKernelModules(filepath.Join(root, "proc"), filepath.Join(root, "sys"), filepath.Join(root, "tree"), SourceScope{}, func(string) (string, bool) { return "", true })
	if len(items) != 1 || items[0].Name != "disk" || len(items[0].RiskReasons) != 1 || !strings.Contains(items[0].RiskReasons[0], "未签名 (E)") {
		t.Fatalf("taint evidence: %+v", items)
	}
}
