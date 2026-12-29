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
		{winPersistRecord{Kind: "taskcache", Name: `\Microsoft\Windows\TaskScheduler\Regular Maintenance`, MissingXML: true}, 15},
		{winPersistRecord{Kind: "taskcache", Name: `Microsoft\OneCore\DirectX\DirectXDatabaseUpdater`, MissingXML: true}, 15},
		{winPersistRecord{Kind: "taskcache", Name: `Microsoft\Windows\Example`, MissingXML: true, MissingSD: true}, 100},
		{winPersistRecord{Kind: "taskcache", Name: `Microsoft\WindowsBackup\Example`, MissingXML: true}, 65},
		{winPersistRecord{Kind: "taskcache", Name: `Vendor\Example`, MissingXML: true}, 65},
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

func TestWinPersistInterceptionRoot(t *testing.T) {
	for _, tc := range []struct{ subject, issuer, hit string }{
		{"CN=Superfish, Inc.", "CN=Superfish, Inc.", "superfish"},
		{"CN=custom", "CN=DO_NOT_TRUST_FiddlerRoot", "do_not_trust_fiddlerroot"},
		{"CN=Corporate Root", "CN=Corporate Root", ""},
	} {
		out := scoreWinPersistRecords([]winPersistRecord{{Kind: "root", Thumbprint: "AB", Subject: tc.subject, Issuer: tc.issuer}}, nil, false)
		if len(out) != 1 || (out[0].RiskScore >= 80) != (tc.hit != "") ||
			(tc.hit != "" && !strings.Contains(strings.Join(out[0].RiskReasons, " "), tc.hit)) {
			t.Errorf("root %q/%q: got %#v", tc.subject, tc.issuer, out)
		}
	}
}

func TestWinPersistNetworkStartupRedirect(t *testing.T) {
	for _, target := range []string{`\\server\share\Startup`, "//server/share/Startup"} {
		row := winPersistRecord{Kind: "userstartup", Name: `User Shell Folders\Startup`, Value: target, User: "S-1-5-21-10", Location: "HKU registry"}
		out := scoreWinPersistRecords([]winPersistRecord{row}, nil, false)
		if len(out) != 1 || out[0].Command != target || out[0].RiskLevel != RiskMedium ||
			out[0].Name != row.User+`\`+row.Name || out[0].Location != row.Location {
			t.Errorf("network redirect %q not surfaced: %#v", target, out)
		}
	}
}

func TestWinPersistAutostartIdentity(t *testing.T) {
	rows := []winPersistRecord{
		{Kind: "run", Name: "Updater", Value: "updater.exe", User: "S-1-5-21-10"},
		{Kind: "run", Name: "Updater", Value: "updater.exe", User: "S-1-5-21-11"},
		{Kind: "startup", Name: `alice\Updater.lnk`, Value: "updater.lnk", User: "Alice"},
		{Kind: "autorun", Name: "AutoRun", Value: "updater.exe"},
		{Kind: "shell", Name: "Shell", Value: "alternate.exe", User: "Alice"},
	}
	out := scoreWinPersistRecords(rows, nil, false)
	want := []string{`S-1-5-21-10\Updater`, `S-1-5-21-11\Updater`, `alice\Updater.lnk`, "AutoRun", `Alice\Shell`}
	if len(out) != len(want) {
		t.Fatalf("got %#v", out)
	}
	for i, name := range want {
		if out[i].Name != name {
			t.Errorf("item %d: got %q, want %q", i, out[i].Name, name)
		}
	}
	prev := ScanResult{Persistence: out[:1]}
	cur := ScanResult{Persistence: out[:2]}
	if added := Diff(prev, cur).NewPersist; len(added) != 1 || added[0].Name != want[1] {
		t.Errorf("diff missed the other account: %#v", added)
	}
	if got := BaselineFingerprints(&cur); len(got) != 2 {
		t.Errorf("fingerprints collapsed distinct accounts: %#v", got)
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
