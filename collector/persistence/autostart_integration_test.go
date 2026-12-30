package persistence_test

import (
	"testing"

	"guardian/collector/persistence"
	"guardian/model"
	"guardian/scan"
)

func TestWinPersistAutostartIdentity(t *testing.T) {
	rows := []persistence.WinPersistRecordFixture{
		{Kind: "run", Name: "Updater", Value: "updater.exe", User: "S-1-5-21-10"},
		{Kind: "run", Name: "Updater", Value: "updater.exe", User: "S-1-5-21-11"},
		{Kind: "startup", Name: `alice\Updater.lnk`, Value: "updater.lnk", User: "Alice"},
		{Kind: "autorun", Name: "AutoRun", Value: "updater.exe"},
		{Kind: "shell", Name: "Shell", Value: "alternate.exe", User: "Alice"},
	}
	out := persistence.ScoreWinPersistRecordsFixture(rows, nil, false, nil, true)
	want := []string{`S-1-5-21-10\Updater`, `S-1-5-21-11\Updater`, `alice\Updater.lnk`, "AutoRun", `Alice\Shell`}
	if len(out) != len(want) {
		t.Fatalf("got %#v", out)
	}
	for i, name := range want {
		if out[i].Name != name {
			t.Errorf("item %d: got %q, want %q", i, out[i].Name, name)
		}
	}
	prev := model.ScanResult{Persistence: out[:1]}
	cur := model.ScanResult{Persistence: out[:2]}
	if added := scan.Diff(prev, cur).NewPersist; len(added) != 1 || added[0].Name != want[1] {
		t.Errorf("diff missed the other account: %#v", added)
	}
	if got := scan.BaselineFingerprints(&cur); len(got) != 2 {
		t.Errorf("fingerprints collapsed distinct accounts: %#v", got)
	}
}
