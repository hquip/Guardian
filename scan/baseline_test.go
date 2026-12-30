package scan

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"guardian/collector/middleware"
	"guardian/collector/shared"
	"guardian/model"
)

func TestBaselineFingerprintsExcludeProcessCapabilities(t *testing.T) {
	scan := model.ScanResult{
		Persistence: []model.PersistenceItem{
			{Category: "systemd", Name: "backup.service", Command: "/usr/bin/backup"},
			{Category: "进程能力", Name: "sudo (PID 10)", Command: "CapEff=CAP_SETUID,CAP_SETGID"},
		},
	}
	before := BaselineFingerprints(&scan)
	want := []string{"PERSIST|systemd|backup.service|/usr/bin/backup"}
	if !slices.Equal(before, want) {
		t.Fatalf("fingerprints = %q, want %q", before, want)
	}

	caps := &scan.Persistence[1]
	if caps.Category != "进程能力" {
		t.Fatalf("capability finding was modified: %+v", caps)
	}
	caps.Name = "sudo (PID 11)"
	caps.Command = "CapEff=CAP_SETGID,CAP_SETUID"
	if added, removed := DiffBaseline(before, BaselineFingerprints(&scan)); len(added) != 0 || len(removed) != 0 {
		t.Fatalf("capability churn produced drift: added=%q removed=%q", added, removed)
	}
}

func TestBaselineIgnoresOnlyLiveNFTCounters(t *testing.T) {
	const legacy = `PERSIST|防火墙规则|inet filter/input|counter packets 12 bytes 220 accept comment "counter packets 1 bytes 2"`
	rule := model.PersistenceItem{Category: "防火墙规则", Name: "inet filter/input",
		Command: `counter packets 99 bytes 8250 accept comment "counter packets 1 bytes 2"`}
	scan := model.ScanResult{Persistence: []model.PersistenceItem{rule}}
	got := BaselineFingerprints(&scan)
	want := []string{`PERSIST|防火墙规则|inet filter/input|counter accept comment "counter packets 1 bytes 2"`}
	if !slices.Equal(got, want) {
		t.Fatalf("fingerprints = %q, want %q", got, want)
	}
	if added, removed := DiffBaseline([]string{legacy}, got); len(added) != 0 || len(removed) != 0 {
		t.Fatalf("traffic produced drift: added=%q removed=%q", added, removed)
	}
	for _, command := range []string{
		`counter packets 99 bytes 8250 drop comment "counter packets 1 bytes 2"`,
		`counter packets 99 bytes 8250 accept comment "counter packets 8 bytes 2"`,
		`accept comment "counter packets 1 bytes 2"`,
	} {
		scan.Persistence[0].Command = command
		if added, removed := DiffBaseline([]string{legacy}, BaselineFingerprints(&scan)); len(added) != 1 || len(removed) != 1 {
			t.Errorf("rule change %q did not produce drift: added=%q removed=%q", command, added, removed)
		}
	}
}

func TestBaselineWebFileModification(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "index.html")
	prefix := "WEBFILE|" + shared.BaselineField.Replace(path) + "|"
	oldRoots := middleware.WebRoots
	middleware.WebRoots = []string{root}
	t.Cleanup(func() { middleware.WebRoots = oldRoots })
	capture := func(content string) BaselineSnapshot {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		_, all := middleware.CollectWebTamper()
		var inventory []string
		for _, fp := range all {
			if strings.HasPrefix(fp, prefix) {
				inventory = append(inventory, fp)
			}
		}
		if len(inventory) != 1 {
			t.Fatalf("want exactly one fingerprint for %q; got %q", path, inventory)
		}
		return CaptureBaseline(&model.ScanResult{WebFileInventory: inventory})
	}
	saved := ParseBaseline(strings.Join(capture("<h1>Welcome</h1>").Lines(), "\n"))
	current := capture("<h1>Changed</h1>")
	diff := CompareBaselines(saved, current)
	if !slices.Equal(diff.Added, current.Fingerprints) || !slices.Equal(diff.Removed, saved.Fingerprints) ||
		slices.Equal(diff.Added, diff.Removed) || len(diff.Added) != 1 {
		t.Fatalf("HTML modification was not reported: %+v", diff)
	}
	unchanged := CompareBaselines(saved, capture("<h1>Welcome</h1>"))
	if len(unchanged.Added)+len(unchanged.Removed) != 0 {
		t.Fatalf("unchanged file produced drift: %+v", unchanged)
	}
	for name, now := range map[string]BaselineSnapshot{
		"legacy or skipped": CaptureBaseline(&model.ScanResult{}),
		"unreadable": CaptureBaseline(&model.ScanResult{Sources: []model.SourceStatus{
			{Dimension: model.DimPersistence, Part: middleware.PartWebTamper, Source: root, Status: model.SourceNoPermission},
		}}),
	} {
		t.Run(name, func(t *testing.T) {
			diff := CompareBaselines(saved, ParseBaseline(strings.Join(now.Lines(), "\n")))
			if len(diff.Added)+len(diff.Removed) != 0 || !slices.ContainsFunc(diff.Uncompared, func(gap BaselineInventoryGap) bool {
				return gap.Prefix == "WEBFILE" && gap.Current.State != ""
			}) {
				t.Fatalf("missing inventory should not be reported as deletion: %+v", diff)
			}
		})
	}
}
