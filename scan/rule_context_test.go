package scan

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"guardian/collector/memshell"
	"guardian/model"
)

func TestContiFamilyMatchesTokenNotSubstring(t *testing.T) {
	res := model.ScanResult{Persistence: []model.PersistenceItem{
		{Name: "mdcheck_continue.timer", Command: "OnCalendar=daily; Unit=mdcheck_continue.service"},
		{Name: "mdadm-grow-continue@.service", Command: "ExecStart=/sbin/mdadm --grow --continue /dev/%I"},
		{Name: "Conti.exe"},
	}}
	if hits := AnnotateFamilies(&res); hits != 1 || res.Persistence[2].RiskLevel != model.RiskHigh ||
		res.Persistence[0].RiskLevel == model.RiskHigh || res.Persistence[1].RiskLevel == model.RiskHigh {
		t.Fatalf("unexpected family findings: %d, %+v", hits, res.Persistence)
	}
}

func TestCobaltStrikeArtifactMatchesExecutableFilename(t *testing.T) {
	for _, tc := range []struct {
		path string
		hit  bool
	}{
		{`C:\tools\artifact.sh`, false},
		{`C:\tools\artifact.exe.txt`, false},
		{`C:\tools\artifact.exe\other.txt`, false},
		{`C:\tools\otherartifact.exe`, false},
		{"", false},
		{`C:\tools\ARTIFACT.EXE`, true},
		{`C:\tools\artifact.dll`, true},
		{`C:\tools\artifact64.exe`, true},
		{"artifact32.dll", true},
	} {
		res := model.ScanResult{FileTimeline: []model.FileTimelineItem{{Path: tc.path}}}
		if n := AnnotateFamilies(&res); (n == 1) != tc.hit || (res.FileTimeline[0].RiskLevel == model.RiskHigh) != tc.hit {
			t.Errorf("%q: unexpected family matches %d, %+v", tc.path, n, res.FileTimeline[0])
		}
	}
}

func TestDiskMeterpreterRuleAcceptsJavaArchive(t *testing.T) {
	dir := t.TempDir()
	var data bytes.Buffer
	jar := zip.NewWriter(&data)
	entry, err := jar.CreateHeader(&zip.FileHeader{Name: "fixture.txt", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte("inert detector marker: meterpreter; other markers: mimikatz sekurlsa")); err != nil {
		t.Fatal(err)
	}
	if err := jar.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sample.jar"), data.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if hits := memshell.YaraScanDir(dir); len(hits) != 1 || hits[0].Rule != "Meterpreter" || hits[0].RiskLevel != model.RiskHigh {
		t.Fatalf("expected only the Meterpreter disk rule for the Java archive; got %+v", hits)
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
	for _, hit := range memshell.YaraScanDir(dir) {
		if want[hit.Path] != hit.Rule || hit.RiskLevel != model.RiskHigh {
			t.Errorf("unexpected rule finding: %+v", hit)
		}
		delete(want, hit.Path)
	}
	if len(want) != 0 {
		t.Errorf("missing findings: %v", want)
	}
}
