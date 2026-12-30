package offline

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"guardian/collector/memshell"
	ioc "guardian/ioc/indicators"
	"guardian/model"
)

func packageFixtureManifest(entries map[string][]byte, linux bool) []byte {
	var b strings.Builder
	heading, prefix := "Guardian Windows 证据包\n\nSHA256  文件\n", ""
	if linux {
		heading = "Guardian 证据包\n\nSHA256（每个文件的完整性哈希）  路径\n"
		prefix = "/"
	}
	b.WriteString(heading)
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		fmt.Fprintf(&b, "%x  %s%s\n", sha256.Sum256(entries[name]), prefix, name)
	}
	if linux {
		b.WriteString("\n未完整读取/缺失来源清单（完整状态见 evidence/SOURCES.json）\n")
		b.WriteString("无权限  \"/etc/shadow\"  \"fixture\"\n")
	}
	return []byte(b.String())
}

func packageFixtureGzip(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	g := gzip.NewWriter(&b)
	if _, err := g.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func packageFixtureTar(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		data := entries[name]
		if err := w.WriteHeader(&tar.Header{Name: "evidence/" + name, Mode: 0600, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func packageFixtureZip(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		f, err := w.CreateHeader(&zip.FileHeader{Name: "evidence/" + name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(entries[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func writePackageFixture(t *testing.T, kind string, entries map[string][]byte) string {
	t.Helper()
	root := t.TempDir()
	switch kind {
	case "tar.gz", "tgz":
		f := filepath.Join(root, "case."+kind)
		writeFixture(t, f, packageFixtureGzip(t, packageFixtureTar(t, entries)))
		return f
	case "zip":
		f := filepath.Join(root, "case.zip")
		writeFixture(t, f, packageFixtureZip(t, entries))
		return f
	case "wrapped directory":
		root = filepath.Join(root, "evidence")
		fallthrough
	case "directory":
		for name, data := range entries {
			f := filepath.Join(root, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(f), 0700); err != nil {
				t.Fatal(err)
			}
			writeFixture(t, f, data)
		}
		if kind == "wrapped directory" {
			return filepath.Dir(root)
		}
		return root
	default:
		t.Fatal("unknown evidence fixture format", kind)
		return ""
	}
}

func hasEvidenceSource(s []model.SourceStatus, suffix string, state model.SourceState) bool {
	return slices.ContainsFunc(s, func(row model.SourceStatus) bool {
		return strings.HasSuffix(row.Source, suffix) && row.Status == state
	})
}

func TestAnalyzeEvidencePackageClean(t *testing.T) {
	for _, kind := range []string{"tar.gz", "tgz", "zip", "directory", "wrapped directory"} {
		t.Run(kind, func(t *testing.T) {
			files := map[string][]byte{"etc/passwd": []byte("root:x:0:0:root:/root:/bin/bash\n"),
				"etc/hosts": []byte("127.0.0.1 localhost\n"), "home/alice/.bash_history": []byte("pwd\n")}
			linux := kind != "zip"
			if linux {
				files["SOURCES.json"] = []byte("[]")
			} else {
				files["logs/System.evtx"] = fixtureFile(time.Now(), (fixtureEvent{6005, "System", "HOST", nil}).record)
			}
			files["MANIFEST.txt"] = packageFixtureManifest(files, linux)
			out, s := AnalyzeEvidencePackage(writePackageFixture(t, kind, files), 1, nil)
			if !out.Integrity.ManifestVerified || out.Integrity.Verified != len(files)-1 || len(out.Findings) != 0 ||
				len(out.Accounts) != 1 || !hasEvidenceSource(s, "MANIFEST.txt", model.SourceRead) {
				t.Fatalf("result=%+v coverage=%+v", out, s)
			}
			for _, row := range s {
				if row.Incomplete() {
					t.Errorf("unexpected incomplete source: %+v", row)
				}
			}
		})
	}
}

func TestAnalyzeEvidencePackageIntegrityFailures(t *testing.T) {
	entries := map[string][]byte{"data.txt": []byte("was original"), "missing.txt": []byte("missing entry")}
	manifest := packageFixtureManifest(entries, true)
	entries["MANIFEST.txt"] = manifest
	entries["data.txt"] = []byte("changed")
	entries["extra.txt"] = []byte("unexpected entry")
	delete(entries, "missing.txt")
	r, s := AnalyzeEvidencePackage(writePackageFixture(t, "tar.gz", entries), 0, nil)
	if r.Integrity.ManifestVerified || !slices.Equal(r.Integrity.Mismatched, []string{"evidence/data.txt"}) ||
		!slices.Equal(r.Integrity.Missing, []string{"evidence/missing.txt"}) || !slices.Equal(r.Integrity.Unexpected, []string{"evidence/extra.txt"}) ||
		len(r.Findings) != 3 || r.Findings[0].RiskLevel != model.RiskHigh ||
		!hasEvidenceSource(s, "MANIFEST.txt", model.SourcePartial) || !hasEvidenceSource(s, "missing.txt", model.SourceError) {
		t.Fatalf("result=%+v coverage=%+v", r, s)
	}
	for _, tc := range []struct {
		name  string
		data  []byte
		state model.SourceState
	}{
		{"absent", nil, model.SourcePartial},
		{"corrupt", []byte("not a manifest"), model.SourceError},
		{"corrupt row", bytes.Replace(manifest, []byte("  /data.txt"), []byte("  /../invalid"), 1), model.SourcePartial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string][]byte{"etc/passwd": []byte("root:x:0:0:root:/root:/bin/bash\n")}
			if tc.data != nil {
				files["MANIFEST.txt"] = tc.data
			}
			r, s := AnalyzeEvidencePackage(writePackageFixture(t, "directory", files), 1, nil)
			if r.Integrity.ManifestVerified || len(r.Accounts) != 1 || !hasEvidenceSource(s, "MANIFEST.txt", tc.state) {
				t.Fatalf("result=%+v coverage=%+v", r, s)
			}
		})
	}
}

func TestAnalyzeEvidencePackageIntrusion(t *testing.T) {
	memshell.SetExtraRulesText("[Evidence_Fixture|test|1]\nstr:fixture-rule-marker\n")
	t.Cleanup(func() { memshell.SetExtraRulesText("") })
	event := fixtureEvent{4688, "Security", "HOST", [][2]string{{"CommandLine", `C:\Temp\mimikatz.exe`}}}
	saved := []model.SourceStatus{{Source: "/etc/shadow", Dimension: model.DimAccounts, Status: model.SourceNoPermission}}
	sources, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	ps := []byte{0xff, 0xfe}
	for _, w := range utf16.Encode([]rune("powershell -EncodedCommand harmless-fixture\r\n")) {
		ps = diskLE.AppendUint16(ps, w)
	}
	files := map[string][]byte{
		"etc/passwd":                            []byte("root:x:0:0:root:/root:/bin/bash\nfixture:x:0:0:fixture:/root:/bin/bash\n"),
		"etc/ld.so.preload":                     []byte("/tmp/fixture.so\n"),
		"etc/cron.d/job":                        []byte("* * * * * root /tmp/fixture --marker 'bash -i' fixture-rule-marker example.test\n"),
		"evtx/Security.evtx":                    fixtureFile(time.Now(), event.record),
		"Users/fixture/ConsoleHost_history.txt": ps,
		"Windows/System32/drivers/etc/hosts":    []byte("0.0.0.0 windowsupdate.microsoft.com\n"),
		"SOURCES.json":                          sources,
	}
	files["MANIFEST.txt"] = packageFixtureManifest(files, true)
	db := ioc.Parse("example.test")
	out, s := AnalyzeEvidencePackage(writePackageFixture(t, "tar.gz", files), 1, &db)
	if !out.Integrity.ManifestVerified || !slices.Equal(out.CollectionSources, saved) ||
		!hasEvidenceSource(s, "/etc/shadow", model.SourceNoPermission) {
		t.Fatalf("integrity=%+v coverage=%+v", out.Integrity, s)
	}
	if !slices.ContainsFunc(out.Accounts, func(a model.AccountItem) bool {
		return a.Username == "fixture" && a.UID == 0 && a.RiskLevel == model.RiskHigh
	}) || !slices.ContainsFunc(out.EventLogs, func(e model.EventLogItem) bool {
		return e.EventID == 4688 && e.RiskLevel == model.RiskHigh
	}) || !slices.ContainsFunc(out.CmdHistory, func(c model.CmdHistoryItem) bool {
		return c.User == "fixture" && c.Shell == "powershell"
	}) {
		t.Errorf("missing account, EVTX, or Windows history signal: %+v", out)
	}
	for _, suffix := range []string{"etc/ld.so.preload", "etc/cron.d/job", "drivers/etc/hosts"} {
		if !slices.ContainsFunc(out.Persistence, func(p model.PersistenceItem) bool {
			return strings.HasSuffix(p.Location, suffix) && p.RiskLevel == model.RiskHigh
		}) {
			t.Errorf("missing high-risk item at %s: %+v", suffix, out.Persistence)
		}
	}
	if !slices.ContainsFunc(out.RuleHits, func(r model.RuleHit) bool { return r.Rule == "Evidence_Fixture" }) ||
		!slices.ContainsFunc(out.Findings, func(f model.Finding) bool {
			return slices.Contains(f.RiskReasons, "IOC:example.test")
		}) {
		t.Errorf("missing rule or IOC evidence: %+v", out)
	}
}

func TestAnalyzeEvidencePackageArchiveFailures(t *testing.T) {
	files := map[string][]byte{"entry.txt": []byte("fixture-checksum-marker")}
	files["MANIFEST.txt"] = packageFixtureManifest(files, true)
	tarData := packageFixtureTar(t, files)
	badGzip := packageFixtureGzip(t, tarData)
	badGzip[len(badGzip)-8] ^= 1
	badZip := packageFixtureZip(t, files)
	pos := bytes.Index(badZip, files["entry.txt"])
	if pos < 0 {
		t.Fatal("could not corrupt stored ZIP payload")
	}
	badZip[pos] ^= 1
	for _, c := range []struct {
		name   string
		data   []byte
		suffix string
		state  model.SourceState
	}{
		{"missing.tgz", nil, "missing.tgz", model.SourceError},
		{"invalid.tgz", []byte("not an archive"), "invalid.tgz", model.SourceError},
		{"invalid.zip", []byte("not an archive"), "invalid.zip", model.SourceError},
		{"gzip-checksum.tgz", badGzip, "gzip-checksum.tgz", model.SourcePartial},
		{"tar-end.tgz", packageFixtureGzip(t, tarData[:len(tarData)-1024]), "tar-end.tgz", model.SourcePartial},
		{"zip-checksum.zip", badZip, "entry.txt", model.SourceError},
		{"unsafe-member.zip", packageFixtureZip(t, map[string][]byte{"../entry.txt": files["entry.txt"]}), "unsafe-member.zip", model.SourceError},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := filepath.Join(t.TempDir(), c.name)
			if c.data != nil {
				writeFixture(t, f, c.data)
			}
			r, s := AnalyzeEvidencePackage(f, 0, nil)
			if r.Integrity.ManifestVerified || !hasEvidenceSource(s, c.suffix, c.state) {
				t.Fatalf("result=%+v coverage=%+v", r, s)
			}
		})
	}
}

func TestEvidenceWindowsRegistryAndUnexaminedCoverage(t *testing.T) {
	script := "Windows Registry Editor Version 5.00\r\n\r\n" +
		"[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]\r\n" +
		`"Fixture"="C:\\Windows\\fixture.exe guardian42-archive.example.invalid fixture-registry-rule"` + "\r\n"
	encode := func(s string, order binary.AppendByteOrder) []byte {
		b := order.AppendUint16(nil, 0xfeff)
		for _, char := range utf16.Encode([]rune(s)) {
			b = order.AppendUint16(b, char)
		}
		return b
	}
	memshell.SetExtraRulesText("[Registry_Fixture|test|1]\nstr:fixture-registry-rule\n")
	defer memshell.SetExtraRulesText("")
	files := map[string][]byte{
		"reg_Run-HKCU.reg":   encode(script, binary.LittleEndian),
		"reg_RunOnce.reg":    encode(strings.ReplaceAll(script, "\\Run]", "\\RunOnce]"), binary.BigEndian),
		"reg_UTF8.reg":       []byte(script),
		"reg_Services.reg":   []byte("Windows Registry Editor Version 5.00\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services]\n"),
		"prefetch/SAMPLE.pf": {0, 1, 2},
	}
	files["MANIFEST.txt"] = packageFixtureManifest(files, false)
	db := ioc.Parse("guardian42-archive.example.invalid")
	out, statuses := AnalyzeEvidencePackage(writePackageFixture(t, "zip", files), 0, &db)
	if !out.Integrity.ManifestVerified || len(out.Persistence) != 3 || len(out.RuleHits) != 3 {
		t.Fatalf("unexpected registry result: %+v; statuses=%+v", out, statuses)
	}
	for _, name := range []string{"reg_Run-HKCU.reg", "reg_RunOnce.reg", "reg_UTF8.reg"} {
		if !slices.ContainsFunc(out.Persistence, func(p model.PersistenceItem) bool {
			return p.Name == "Fixture" && strings.Contains(p.Location, name) &&
				strings.Contains(p.Command, `C:\Windows\fixture.exe guardian42-archive.example.invalid`)
		}) || !slices.ContainsFunc(out.Findings, func(f model.Finding) bool {
			return f.Title == "Evidence IOC match" && strings.HasSuffix(f.Source, "/"+name)
		}) || !hasEvidenceSource(statuses, name, model.SourceRead) {
			t.Errorf("missing decoded Run value, IOC, or source status for %s", name)
		}
	}
	if !hasEvidenceSource(statuses, "reg_Services.reg", model.SourceRead) || !hasEvidenceSource(statuses, "SAMPLE.pf", model.SourceFormatUnsupported) {
		t.Errorf("missing per-entry coverage: %+v", statuses)
	}
}

func TestEvidenceCollectionSourcesStripControls(t *testing.T) {
	want := model.SourceStatus{Dimension: model.DimLogAudit, Part: "SSH", Source: "/var/log/auth.log", Detail: "access denied", Count: 2, Status: model.SourceNoPermission}
	saved := want
	saved.Dimension += "\x1b[2K"
	saved.Part += "\u009b31m"
	saved.Source = "\x1b]0;title\x07" + saved.Source + "\r\n"
	saved.Detail = "\u202eaccess\x00 denied\x1b]8;;https://example.test\x1b\\"
	data, err := json.Marshal([]model.SourceStatus{saved})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"SOURCES.json": data}
	files["MANIFEST.txt"] = packageFixtureManifest(files, true)
	result, sources := AnalyzeEvidencePackage(writePackageFixture(t, "zip", files), 0, nil)
	if !slices.Equal(result.CollectionSources, []model.SourceStatus{want}) || !slices.Contains(sources, want) {
		t.Fatalf("collection sources=%+v, statuses=%+v", result.CollectionSources, sources)
	}
}

func TestAnalyzeEvidencePackageCorruptArtifacts(t *testing.T) {
	files := map[string][]byte{"SOURCES.json": []byte("{"), "logs/corrupt.evtx": []byte("ElfFile\x00")}
	files["MANIFEST.txt"] = packageFixtureManifest(files, false)
	r, s := AnalyzeEvidencePackage(writePackageFixture(t, "zip", files), 0, nil)
	if !r.Integrity.ManifestVerified || !hasEvidenceSource(s, "SOURCES.json", model.SourceError) ||
		!hasEvidenceSource(s, "corrupt.evtx", model.SourceError) {
		t.Fatalf("result=%+v coverage=%+v", r, s)
	}
}
