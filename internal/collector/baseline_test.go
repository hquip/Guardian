package collector

import (
	"slices"
	"testing"
)

func TestBaselineFingerprintsExcludeProcessCapabilities(t *testing.T) {
	scan := ScanResult{
		Persistence: []PersistenceItem{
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
