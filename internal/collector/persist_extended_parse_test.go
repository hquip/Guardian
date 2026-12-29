package collector

import (
	"encoding/xml"
	"strings"
	"testing"
)

func TestScoreWinTaskActions(t *testing.T) {
	const data = `<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions>
	<Exec><Command>clean.exe</Command></Exec>
	<ComHandler><ClassId>ignored</ClassId></ComHandler>
	<Exec><Command>C:\Temp\chisel.exe</Command><Arguments>--test</Arguments></Exec>
	<Exec><Command>mimikatz.exe</Command></Exec>
	<Exec/>
	</Actions></Task>`
	var task struct{ Actions struct{ Exec []winTaskExec } }
	if err := xml.Unmarshal([]byte(data), &task); err != nil {
		t.Fatal(err)
	}
	if got := scoreWinTaskActions(task.Actions.Exec, `Microsoft\Windows\Example`, "file"); len(got) != 2 || got[0].Command != `C:\Temp\chisel.exe --test` || got[1].Command != "mimikatz.exe" {
		t.Fatalf("missed suspicious later action: %#v", got)
	}
	if got := scoreWinTaskActions(task.Actions.Exec, `Vendor\Example`, "file"); len(got) != 3 || got[0].Command != "clean.exe" {
		t.Fatalf("missed third-party action: %#v", got)
	}
	if got := scoreWinTaskActions(nil, "empty", "file"); len(got) != 0 {
		t.Fatalf("empty task produced %#v", got)
	}
}

func TestScoreWinPersistRecords(t *testing.T) {
	root := `D:\Windows`
	for _, tc := range []struct {
		row   winPersistRecord
		score int
	}{
		{winPersistRecord{Kind: "servicedll", Value: `%SystemRoot%\System32\svc.dll`, SystemRoot: root}, 0},
		{winPersistRecord{Kind: "servicedll", Value: `\SystemRoot\SysWOW64\svc.dll`, SystemRoot: root}, 0},
		{winPersistRecord{Kind: "servicedll", Value: `D:\Windows\System32\..\svc.dll`, SystemRoot: root}, 60},
		{winPersistRecord{Kind: "servicedll", Value: `D:\Users\any\svc.dll`, SystemRoot: root}, 80},
		{winPersistRecord{Kind: "taskcache", MissingSD: true}, 85},
		{winPersistRecord{Kind: "taskcache", MissingXML: true}, 65},
		{winPersistRecord{Kind: "taskcache"}, 0},
		{winPersistRecord{Kind: "root", Thumbprint: "A", KnownRoot: true}, 0},
		{winPersistRecord{Kind: "root", Thumbprint: "A", Subject: "CN=X", Issuer: "CN=X"}, 35},
		{winPersistRecord{Kind: "root"}, 0},
		{winPersistRecord{Kind: "autorun", Value: "example.exe"}, 55},
		{winPersistRecord{Kind: "autorun", Value: " "}, 0},
		{winPersistRecord{Kind: "defender-extension", Name: ".ps1"}, 70},
		{winPersistRecord{Kind: "defender-process", Name: `C:\Users\any\proc.exe`}, 70},
		{winPersistRecord{Kind: "shell", Value: `D:\Windows\explorer.exe`, SystemRoot: root}, 0},
		{winPersistRecord{Kind: "shell", Value: "explorer.exe, alternate.exe", SystemRoot: root}, 75},
		{winPersistRecord{Kind: "userinit", Value: `D:\Windows\System32\userinit.exe,`, SystemRoot: root}, 0},
		{winPersistRecord{Kind: "userinit", Value: `D:\Windows\System32\other.exe,`, SystemRoot: root}, 75},
		{winPersistRecord{Kind: "screensaver", Value: `D:\Vendor\demo.scr`, SystemRoot: root}, 45},
		{winPersistRecord{Kind: "logon-script", Value: `D:\Vendor\logon.cmd`}, 55},
		{winPersistRecord{Kind: "run", Value: `D:\Vendor\tray.exe`, User: "S-1-5-21-10"}, 15},
		{winPersistRecord{Kind: "startup", Value: `D:\Vendor\link.lnk`, User: "S-1-5-21-11"}, 15},
		{winPersistRecord{Kind: "unknown", Value: "ignore"}, 0},
	} {
		out := scoreWinPersistRecords([]winPersistRecord{tc.row}, nil, false)
		if tc.score == 0 && len(out) != 0 || tc.score > 0 && (len(out) != 1 || out[0].RiskScore != tc.score || out[0].User != tc.row.User) {
			t.Errorf("%#v: got %#v, want score %d", tc.row, out, tc.score)
		}
	}
	if len(scoreWinPersistRecords(nil, nil, false)) != 0 {
		t.Fatal("empty input produced findings")
	}
}

func TestScoreWinPersistSAM(t *testing.T) {
	rows := []winPersistRecord{
		{Kind: "sam-name", Name: "ALICE"},
		{Kind: "sam-name", Name: "Unknown"},
		{Kind: "local-user", Name: "hidden$"},
		{Kind: "sam-record", RegistryRID: "000001F4", EmbeddedRID: "000001F4"},
		{Kind: "sam-record", RegistryRID: "000003EC", EmbeddedRID: "000001F4", Cloned: true},
		{Kind: "sam-record", RegistryRID: "000003ED"},
	}
	local := []winPersistRecord{{Name: "alice"}, {Name: "hidden$"}}
	out := scoreWinPersistRecords(rows, local, true)
	if len(out) != 4 || out[0].Name != "Unknown" || out[1].Name != "hidden$" {
		t.Fatalf("unexpected SAM findings: %#v", out)
	}
	if !strings.Contains(strings.Join(out[3].RiskReasons, " "), "相同的 F") {
		t.Fatalf("missing clone evidence: %#v", out[3])
	}
	if out := scoreWinPersistRecords(rows[:2], nil, false); len(out) != 0 {
		t.Fatalf("an unavailable Get-LocalUser must not cause a shadow-account finding: %#v", out)
	}
}
