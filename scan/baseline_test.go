package scan

import (
	"slices"
	"testing"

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
