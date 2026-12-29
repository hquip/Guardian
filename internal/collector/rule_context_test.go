package collector

import (
	"os"
	"path/filepath"
	"testing"
)

func TestContiFamilyMatchesTokenNotSubstring(t *testing.T) {
	res := ScanResult{Persistence: []PersistenceItem{
		{Name: "mdcheck_continue.timer", Command: "OnCalendar=daily; Unit=mdcheck_continue.service"},
		{Name: "mdadm-grow-continue@.service", Command: "ExecStart=/sbin/mdadm --grow --continue /dev/%I"},
		{Name: "Conti.exe"},
	}}
	if hits := AnnotateFamilies(&res); hits != 1 || res.Persistence[2].RiskLevel != RiskHigh ||
		res.Persistence[0].RiskLevel == RiskHigh || res.Persistence[1].RiskLevel == RiskHigh {
		t.Fatalf("unexpected family findings: %d, %+v", hits, res.Persistence)
	}
}

func TestBuiltInDiskRulesRequireMatchingFileContext(t *testing.T) {
	dir := t.TempDir()
	fixtures := []struct {
		name, contents, rule string
	}{
		{"reference.txt", "Documentation keywords: meterpreter, /dev/tcp/, mimikatz, sekurlsa, and gentilkiwi.", ""},
		{"empty.txt", "", ""},
		{"rename.txt", "\x7fELF inert meterpreter marker", "Meterpreter"},
		{"library.dll", "MZ inert mimikatz sekurlsa marker", "Mimikatz"},
		{"shell.sh", "#!/bin/sh\n# test marker: /dev/tcp/\n", "Linux_Reverse_Shell"},
		{"script.txt", "#!/bin/sh\n# test marker: /dev/tcp/\n", "Linux_Reverse_Shell"},
	}
	want := map[string]string{}
	for _, f := range fixtures {
		path := filepath.Join(dir, f.name)
		if err := os.WriteFile(path, []byte(f.contents), 0o600); err != nil {
			t.Fatal(err)
		}
		if f.rule != "" {
			want[path] = f.rule
		}
	}
	for _, hit := range YaraScanDir(dir) {
		if want[hit.Path] != hit.Rule || hit.RiskLevel != RiskHigh {
			t.Errorf("unexpected rule finding: %+v", hit)
		}
		delete(want, hit.Path)
	}
	if len(want) != 0 {
		t.Errorf("missing findings: %v", want)
	}
}
