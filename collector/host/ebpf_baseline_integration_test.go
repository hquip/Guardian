package host_test

import (
	"slices"
	"testing"

	"guardian/collector/host"
	"guardian/model"
	"guardian/scan"
)

func TestBaselineFlaggedEbpfReloadDoesNotDrift(t *testing.T) {
	const summary = "PERSIST|eBPF|程序清单|id=7 pids=20"
	uid, gpl := 0, true
	before := host.EbpfProgramFixture{
		ID: 7, Type: "xdp", Name: `odd "name"`, Tag: "a1", UID: &uid, GPLCompatible: &gpl,
		PIDs: []host.EbpfPIDFixture{{PID: 20, Comm: "old process"}},
	}
	after := before
	after.ID = 42
	after.PIDs = []host.EbpfPIDFixture{{PID: 99, Comm: "new process"}, {PID: 100, Comm: "other"}}
	fingerprints := func(p host.EbpfProgramFixture, name string) []string {
		return scan.BaselineFingerprints(&model.ScanResult{Persistence: []model.PersistenceItem{
			{Category: "eBPF", Name: name, Command: host.DescribeEbpfProgramFixture(p), RiskScore: 35},
			{Category: "eBPF", Name: "程序清单", Command: "id=7 pids=20"},
		}})
	}
	old := fingerprints(before, "程序 7")
	now := fingerprints(after, "程序 42")
	if len(old) != 2 || !slices.Contains(old, summary) || !slices.Equal(old, now) {
		t.Fatalf("reload changed fingerprints: old %q, now %q", old, now)
	}
	if added, removed := scan.DiffBaseline(old, now); len(added)+len(removed) != 0 {
		t.Fatalf("reload drift: +%q -%q", added, removed)
	}
	after.Tag = "b2"
	if added, removed := scan.DiffBaseline(old, fingerprints(after, "程序 42")); len(added) != 1 || len(removed) != 1 {
		t.Fatalf("tag change drift: +%q -%q", added, removed)
	}
}
