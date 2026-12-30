//go:build linux

package host_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"guardian/collector/host"
	"guardian/model"
	"guardian/scan"
)

func TestEbpfBenignOwnerRestartDoesNotDrift(t *testing.T) {
	root := t.TempDir()
	snapshot := func(id, pid string) model.ScanResult {
		dir := filepath.Join(root, pid)
		if err := os.Mkdir(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/usr/bin/normal", filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
		run := func(_ time.Duration, _ string, _ ...string) (string, model.SourceState, string) {
			return `[{"id":` + id + `,"type":"xdp","name":"cilium_normal","tag":"a1","pids":[{"pid":` + pid + ` }]}]`, model.SourceRead, ""
		}
		items, inventory := host.CollectEbpfSnapshotFixture(run, filepath.Join(root, "no-pins"), root, model.SourceScope{}, host.UnknownFixturePackage)
		if len(items) != 0 || len(inventory) != 1 || inventory[0] != "EBPF|xdp|cilium_normal|a1" {
			t.Fatalf("findings: %+v, inventory: %v", items, inventory)
		}
		return model.ScanResult{Persistence: items, EbpfInventory: inventory}
	}
	before, after := snapshot("7", "10"), snapshot("9", "20")
	if got := scan.Diff(before, after); len(got.NewPersist) != 0 {
		t.Fatalf("benign owner restart produced new persistence: %+v", got.NewPersist)
	}
	if added, removed := scan.DiffBaseline(scan.BaselineFingerprints(&before), scan.BaselineFingerprints(&after)); len(added)+len(removed) != 0 {
		t.Fatalf("runtime ID/PID drift: +%q -%q", added, removed)
	}
}
