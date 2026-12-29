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
	items := auditKernelModules(filepath.Join(root, "proc"), filepath.Join(root, "sys"), filepath.Join(root, "tree"), src)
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
	if got := auditKernelModules(filepath.Join(root, "absent"), filepath.Join(root, "sys"), filepath.Join(root, "no-tree"), src); len(got) != 1 || got[0].Name != "unsigned" {
		t.Fatalf("missing inventories must not create mismatch findings: %+v", got)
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
	items := collectEbpfSnapshot(run, filepath.Join(root, "pins"), src)
	if len(items) != 2 || !strings.Contains(items[0].Command, "pids=36(demo)") || !strings.HasSuffix(items[1].Location, "nested/object") {
		t.Fatalf("findings: %+v", items)
	}
	for _, want := range []SourceState{SourceMissingDep, SourceNoPermission, SourceNotFound} {
		run := func(_ time.Duration, _ string, _ ...string) (string, SourceState, string) {
			if want == SourceNotFound {
				return "[]", SourceRead, ""
			}
			return "", want, "fixture"
		}
		if got := collectEbpfSnapshot(run, filepath.Join(root, "absent"), src); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
		if got := tracker.List(); got[len(got)-2].Status != want || got[len(got)-1].Status != SourceNotFound {
			t.Fatalf("statuses: %+v", got)
		}
	}
}
