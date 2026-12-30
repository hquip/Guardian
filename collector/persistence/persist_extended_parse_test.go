package persistence

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"guardian/collector/shared"
	"guardian/model"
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
		{winPersistRecord{Kind: "root", Thumbprint: strings.Repeat("A", 40), Subject: "CN=X", Issuer: "CN=X"}, 75},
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
		out := scoreWinPersistRecords([]winPersistRecord{tc.row}, nil, false, nil, true)
		if tc.score == 0 && len(out) != 0 || tc.score > 0 && (len(out) != 1 || out[0].RiskScore != tc.score || out[0].User != tc.row.User) {
			t.Errorf("%#v: got %#v, want score %d", tc.row, out, tc.score)
		}
	}
	if len(scoreWinPersistRecords(nil, nil, false, nil, true)) != 0 {
		t.Fatal("empty input produced findings")
	}
}

func TestWinPersistInterceptionRoot(t *testing.T) {
	for _, tc := range []struct{ subject, issuer, hit string }{
		{"CN=Superfish, Inc.", "CN=Superfish, Inc.", "superfish"},
		{"CN=custom", "CN=DO_NOT_TRUST_FiddlerRoot", "do_not_trust_fiddlerroot"},
		{"CN=Corporate Root", "CN=Corporate Root", ""},
	} {
		out := scoreWinPersistRecords([]winPersistRecord{{Kind: "root", Thumbprint: strings.Repeat("AB", 20), Subject: tc.subject, Issuer: tc.issuer}}, nil, false, nil, true)
		if len(out) != 1 || (out[0].RiskScore >= 80) != (tc.hit != "") ||
			(tc.hit != "" && !strings.Contains(strings.Join(out[0].RiskReasons, " "), tc.hit)) {
			t.Errorf("root %q/%q: got %#v", tc.subject, tc.issuer, out)
		}
	}
}

func TestWinPersistRootTrust(t *testing.T) {
	sha1, sha256 := strings.Repeat("AB", 20), strings.Repeat("CD", 32)
	ref := winPersistRecord{Kind: "authroot", RegistryThumbprint: strings.ToLower(sha1), Thumbprint: sha1, ThumbprintSHA256: sha256}
	root := winPersistRecord{Kind: "root", Thumbprint: "ab:" + sha1[2:], ThumbprintSHA256: sha256}
	for _, tc := range []struct {
		name, subject string
		ref           winPersistRecord
		org           shared.WinRootThumbprints
		score         int
	}{
		{name: "AuthRoot SHA-256", ref: ref},
		{name: "AuthRoot SHA-1 registry-only reference", ref: winPersistRecord{Kind: "authroot", RegistryThumbprint: sha1}},
		{name: "organization SHA-256", org: shared.WinRootThumbprints{sha256: true}},
		{name: "organization SHA-1", org: shared.WinRootThumbprints{sha1: true}},
		{name: "public CA name spoof", subject: "CN=DigiCert Global Root CA", ref: winPersistRecord{Kind: "authroot", RegistryThumbprint: sha1, Thumbprint: sha1, ThumbprintSHA256: strings.Repeat("FF", 32)}, score: 75},
		{name: "unknown self-signed", subject: "CN=Arbitrary Root", score: 75},
		{name: "interception despite AuthRoot match", subject: "CN=Superfish", ref: ref, score: 80},
		{name: "organization approved interception", subject: "CN=Superfish", org: shared.WinRootThumbprints{sha256: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root.Subject, root.Issuer = tc.subject, tc.subject
			got := scoreWinPersistRecords([]winPersistRecord{root, tc.ref}, nil, false, tc.org, true)
			if tc.score == 0 {
				if len(got) != 0 {
					t.Fatalf("trusted root reported: %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].RiskScore != tc.score ||
				!strings.Contains(got[0].Command, "SHA-256="+sha256) || !strings.Contains(got[0].Command, "SHA-1="+sha1) {
				t.Fatalf("want root score %d and both thumbprints, got %+v", tc.score, got)
			}
		})
	}
}

func TestWinPersistBuiltinMicrosoftRoots(t *testing.T) {
	const subject = "CN=Microsoft Root Certificate Authority"
	const thumbprint = "CDD4EEAE6000AC7F40C3802C171E30148030C072"
	for _, tc := range []struct {
		name, thumb, registryThumb string
		score                      int
	}{
		{name: "expired stock root", thumb: "cd:d4:" + thumbprint[4:]},
		{name: "same name and same prefix, different thumbprint", thumb: thumbprint[:39] + "3", score: 85},
		{name: "unverified registry key does not establish trust", registryThumb: thumbprint, score: 45},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := winPersistRecord{Kind: "root", Thumbprint: tc.thumb, RegistryThumbprint: tc.registryThumb}
			if tc.thumb != "" {
				root.Subject, root.Issuer, root.Expired = subject, subject, true
			}
			got := scoreWinPersistRecords([]winPersistRecord{root}, nil, false, nil, true)
			if tc.score == 0 && len(got) != 0 || tc.score > 0 && (len(got) != 1 || got[0].RiskScore != tc.score) {
				t.Fatalf("want score %d, got %+v", tc.score, got)
			}
		})
	}
}

func TestLoadWinOrgRoots(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	sha256 := fmt.Sprintf("%X", sha256.Sum256(der))
	sha1 := strings.Repeat("AB", 20)
	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	encodeUTF16 := func(order binary.AppendByteOrder, text string) []byte {
		data := order.AppendUint16(nil, 0xfeff)
		for _, unit := range utf16.Encode([]rune(text)) {
			data = order.AppendUint16(data, unit)
		}
		return data
	}
	for _, tc := range []struct {
		name  string
		data  []byte
		want  shared.WinRootThumbprints
		state model.SourceState
	}{
		{"DER", der, shared.WinRootThumbprints{sha256: true}, model.SourceRead},
		{"PEM", pemCert, shared.WinRootThumbprints{sha256: true}, model.SourceRead},
		{"UTF-8 BOM PEM", append([]byte("\uFEFF"), pemCert...), shared.WinRootThumbprints{sha256: true}, model.SourceRead},
		{"UTF-16LE list", encodeUTF16(binary.LittleEndian, "# 组织根证书\r\n"+sha1+"\r\n"), shared.WinRootThumbprints{sha1: true}, model.SourceRead},
		{"UTF-16BE PEM", encodeUTF16(binary.BigEndian, string(pemCert)), shared.WinRootThumbprints{sha256: true}, model.SourceRead},
		{"PEM marker in comment", []byte("# -----BEGIN CERTIFICATE-----\n" + sha1), shared.WinRootThumbprints{sha1: true}, model.SourceRead},
		{"list", []byte("# roots\nSHA256:cd:" + strings.Repeat("CD", 31) + "\nsha1: ab-" + sha1[2:]), shared.WinRootThumbprints{strings.Repeat("CD", 32): true, sha1: true}, model.SourceRead},
		{"empty", []byte("# no roots\n"), nil, model.SourceRead},
		{"invalid", []byte("not a fingerprint"), nil, model.SourceNoPermission},
		{"truncated UTF-16", []byte{0xff, 0xfe, 0x41}, nil, model.SourceNoPermission},
		{"missing", nil, nil, model.SourceNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "roots")
			if tc.data != nil {
				if err := os.WriteFile(path, tc.data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			tracker := &model.SourceTracker{}
			got := shared.LoadWinOrgRoots(path, tracker.Scope(model.DimPersistence, "证书"), filepath.IsAbs)
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for thumbprint := range tc.want {
				if !got[thumbprint] {
					t.Errorf("missing %q: %v", thumbprint, got)
				}
			}
			if statuses := tracker.List(); len(statuses) != 1 || statuses[0].Status != tc.state || !strings.Contains(statuses[0].Source, path) {
				t.Fatalf("want %s for %s, got %+v", tc.state, path, statuses)
			}
			if tc.state != model.SourceRead {
				items := scoreWinPersistRecords([]winPersistRecord{{Kind: "root", Thumbprint: sha1, ThumbprintSHA256: sha256}}, nil, false, got, true)
				if len(items) != 1 || items[0].RiskScore < 65 {
					t.Fatalf("unreadable baseline suppressed an unmatched root: %+v", items)
				}
			}
		})
	}
}

func TestWinPersistNetworkStartupRedirect(t *testing.T) {
	for _, target := range []string{`\\server\share\Startup`, "//server/share/Startup"} {
		row := winPersistRecord{Kind: "userstartup", Name: `User Shell Folders\Startup`, Value: target, User: "S-1-5-21-10", Location: "HKU registry"}
		out := scoreWinPersistRecords([]winPersistRecord{row}, nil, false, nil, true)
		if len(out) != 1 || out[0].Command != target || out[0].RiskLevel != model.RiskMedium ||
			out[0].Name != row.User+`\`+row.Name || out[0].Location != row.Location {
			t.Errorf("network redirect %q not surfaced: %#v", target, out)
		}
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
	out := scoreWinPersistRecords(rows, local, true, nil, true)
	if len(out) != 4 || out[0].Name != "Unknown" || out[1].Name != "hidden$" {
		t.Fatalf("unexpected SAM findings: %#v", out)
	}
	if !strings.Contains(strings.Join(out[3].RiskReasons, " "), "相同的 F") {
		t.Fatalf("missing clone evidence: %#v", out[3])
	}
	if out := scoreWinPersistRecords(rows[:2], nil, false, nil, true); len(out) != 0 {
		t.Fatalf("an unavailable Get-LocalUser must not cause a shadow-account finding: %#v", out)
	}
}
