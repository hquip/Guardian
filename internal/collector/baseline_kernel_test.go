package collector

import (
	"slices"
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
