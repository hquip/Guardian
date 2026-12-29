package collector

import (
	"slices"
	"testing"
)

func TestBaselineFingerprintsKernelInventory(t *testing.T) {
	r := ScanResult{
		KernelModules: []string{"overlay", "nf_tables", "overlay", ""},
		Persistence: []PersistenceItem{
			{Category: "eBPF", Name: "程序 7", Command: `id=7 type=xdp name="cilium_net" tag="deadbeef" uid=0 pids=7(test)`},
			{Category: "eBPF", Name: "程序 8", Command: `id=8 type=xdp name="cilium_net" tag="deadbeef"`},
			{Category: "eBPF", Name: "程序 9", Command: `id=9 type=tracing name="" tag="1234"`},
			{Category: "eBPF", Name: "pinned 对象", Location: "/sys/fs/bpf/net|trace\nlog"},
			{Category: "eBPF", Name: "pinned 对象"},
			{Category: "eBPF", Name: "invalid", Command: `id=11 type=xdp name="cut`},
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

func TestDiffBaselineKernelInventory(t *testing.T) {
	clean := ScanResult{
		KernelModules: []string{"overlay"},
		Persistence: []PersistenceItem{
			{Category: "eBPF", Name: "程序 7", Command: `id=7 type=xdp name="cilium_net" tag="a1" pids=7(clean)`},
		},
	}
	current := clean
	current.Persistence = []PersistenceItem{
		{Category: "eBPF", Name: "程序 100", Command: `id=100 type=xdp name="cilium_net" tag="a1" pids=34(new)`},
	}
	base := BaselineFingerprints(&clean)
	if added, removed := DiffBaseline(base, BaselineFingerprints(&current)); len(added)+len(removed) != 0 {
		t.Fatalf("runtime ID/PID drift: +%q -%q", added, removed)
	}
	current.KernelModules = []string{"overlay", "nf_tables"}
	current.Persistence[0].Command = `id=100 type=xdp name="cilium_net" tag="a2"`
	current.Persistence = append(current.Persistence, PersistenceItem{
		Category: "eBPF", Name: "程序 101", Command: `id=101 type=tracing name="new_prog" tag="b1"`,
	})
	added, removed := DiffBaseline(base, BaselineFingerprints(&current))
	if !slices.Equal(added, []string{"EBPF|tracing|new_prog|b1", "EBPF|xdp|cilium_net|a2", "KMOD|nf_tables"}) ||
		!slices.Equal(removed, []string{"EBPF|xdp|cilium_net|a1"}) {
		t.Fatalf("inventory drift: +%q -%q", added, removed)
	}
}
