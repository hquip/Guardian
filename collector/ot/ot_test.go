package ot

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"guardian/collector/shared"
	"guardian/model"
)

func collectTest(opt Options, procs []model.ProcessInfo, conns []model.Connection) *model.IndustrialInfo {
	return collect(context.Background(), opt, procs, conns, nil, false)
}

func TestEtherNetIPTransport(t *testing.T) {
	for _, tc := range []struct {
		name string
		conn model.Connection
		want bool
	}{
		{"TCP listener on alternate SSH port", model.Connection{Proto: "tcp", LocalPort: 2222, Status: "LISTEN"}, false},
		{"TCP peer on alternate SSH port", model.Connection{Proto: "tcp", RemotePort: 2222, Status: "ESTABLISHED"}, false},
		{"UDP EtherNet/IP implicit I/O", model.Connection{Proto: "udp", LocalPort: 2222}, true},
		{"TCP EtherNet/IP explicit messaging", model.Connection{Proto: "tcp", LocalPort: 44818, Status: "LISTEN"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := DetectRuntime(nil, []model.Connection{tc.conn}); got != tc.want {
				t.Fatalf("DetectRuntime = %t, want %t", got, tc.want)
			}
		})
	}
}

func writeOTFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestProjectProductRecognizesTIAPortalV20(t *testing.T) {
	for _, name := range []string{"project.ap20", "project.zap20", "project.ap19", "project.zap19"} {
		t.Run(name, func(t *testing.T) {
			p, ok := projectProduct(name, root{})
			if !ok || p.name != "Siemens WinCC / TIA / STEP7" {
				t.Fatalf("projectProduct(%q) = %+v, %t", name, p, ok)
			}
		})
	}
	if _, ok := projectProduct("project.ap21", root{}); ok {
		t.Fatal("unlisted version recognized")
	}
}

func TestCleanIT(t *testing.T) {
	out := collectTest(Options{ExtraDirs: []string{t.TempDir()}},
		[]model.ProcessInfo{{Name: "systemd"}}, []model.Connection{{LocalPort: 22, Status: "LISTEN"}})
	if out != nil && (out.Detected || len(out.Findings) != 0) {
		t.Fatalf("unexpected OT result: %+v", out)
	}
}

func TestCleanOT(t *testing.T) {
	dir := t.TempDir()
	writeOTFile(t, filepath.Join(dir, "program.st"), "PROGRAM Clean\nEND_PROGRAM\n")
	writeOTFile(t, filepath.Join(dir, "openplc.log"), "PLC runtime started\nLogin failed once\n")
	procs := []model.ProcessInfo{{PID: 9, Name: "openplc"}}
	conns := []model.Connection{
		{PID: 9, LocalAddr: "0.0.0.0", LocalPort: 502, Status: "LISTEN"},
		{PID: 9, RemoteAddr: "192.168.1.30", LocalPort: 502, Status: "ESTABLISHED"},
	}
	out := collectTest(Options{ExtraDirs: []string{dir}}, procs, conns)
	if out == nil || !out.Detected || !slices.Equal(out.GuardrailsBlocked, []string{"isolate", "kill"}) || !slices.Contains(out.Products, "OpenPLC") {
		t.Fatalf("not detected: %+v", out)
	}
	if len(out.ProjectFiles) != 1 || len(out.ProjectFiles[0].SHA256) != 64 || out.ProjectFiles[0].BaselineStatus != "untracked" {
		t.Fatalf("unexpected files: %+v", out.ProjectFiles)
	}
	if len(out.ProtocolSessions) != 2 || out.ProtocolSessions[1].RiskLevel != model.RiskInfo ||
		len(out.Findings) != 1 || out.Findings[0].RiskLevel != model.RiskMedium {
		t.Fatalf("unexpected OT result: %+v", out)
	}
}

func TestCompromisedOT(t *testing.T) {
	dir := t.TempDir()
	changed := filepath.Join(dir, "changed.st")
	missing := filepath.Join(dir, "missing.st")
	matched := filepath.Join(dir, "matched.st")
	added := filepath.Join(dir, "added.st")
	for _, path := range []string{changed, missing, matched} {
		writeOTFile(t, path, "PROGRAM Clean\nEND_PROGRAM\n")
	}
	opt := Options{ExtraDirs: []string{dir}}
	base := collectTest(opt, nil, nil)
	opt.BaselinePath = filepath.Join(t.TempDir(), "baseline.json")
	if err := SaveBaseline(opt.BaselinePath, base.ProjectFiles); err != nil {
		t.Fatal(err)
	}
	if err := SaveBaseline(opt.BaselinePath, nil); !os.IsExist(err) {
		t.Fatalf("baseline overwrite error = %v", err)
	}
	writeOTFile(t, changed, "(* FORCE_STOP *)\nPROGRAM Changed\nEND_PROGRAM\n")
	writeOTFile(t, added, "PROGRAM Added\nEND_PROGRAM\n")
	if err := os.Remove(missing); err != nil {
		t.Fatal(err)
	}
	writeOTFile(t, filepath.Join(dir, "openplc.log"), "Unauthorized PLC download\nPLC STOP\n"+
		"Authentication failed\nAuthentication failed\nAuthentication failed\n"+
		"Attempted anonymous write\nUnauthorized write to coil\nUnauthorized write to coil\nUnauthorized write to coil\n"+
		"Configuration tampering detected\n")
	out := collectTest(opt, nil, []model.Connection{
		{ProcessName: "openplc", RemoteAddr: "8.8.8.8", LocalPort: 502, Status: "ESTABLISHED"},
		{ProcessName: "unexpected", LocalAddr: "127.0.0.1", LocalPort: 502, Status: "LISTEN"},
	})
	found := map[string]model.RiskLevel{}
	for _, finding := range out.Findings {
		found[finding.Category] = finding.RiskLevel
	}
	for _, cat := range []string{"protocol-public-peer", "protocol-unexpected-process", "project-modified", "project-missing",
		"project-tampering", "unauthorized-program-transfer", "unsafe-plc-mode", "authentication-failures",
		"anonymous-write", "unauthorized-writes", "configuration-tampering"} {
		if found[cat] != model.RiskHigh {
			t.Errorf("%s risk = %q, want high", cat, found[cat])
		}
	}
	if found["project-added"] != model.RiskMedium || len(out.LogAlerts) != 6 {
		t.Fatalf("unexpected project or log results: %+v", out)
	}
	want := map[string]string{changed: "modified", missing: "missing", matched: "matched", added: "added"}
	for _, f := range out.ProjectFiles {
		if f.BaselineStatus != want[f.Path] {
			t.Errorf("%s status = %q, want %q", f.Path, f.BaselineStatus, want[f.Path])
		}
		delete(want, f.Path)
	}
	if len(want) != 0 {
		t.Fatalf("missing project results: %+v", want)
	}
}

func TestBaselineMatchesCaseInsensitivePaths(t *testing.T) {
	dir := t.TempDir()
	realPath := filepath.Join(dir, "project.st")
	oldSpelling := filepath.Join(dir, "PROJECT.ST")
	missing := filepath.Join(dir, "MISSING.ST")
	writeOTFile(t, realPath, "PROGRAM Sample\nEND_PROGRAM\n")
	opt := Options{ExtraDirs: []string{dir}}
	files := collectTest(opt, nil, nil).ProjectFiles
	files[0].Path = oldSpelling
	files = append(files, model.OTProjectFile{Path: missing, SHA256: files[0].SHA256})
	opt.BaselinePath = filepath.Join(t.TempDir(), "baseline.json")
	if err := SaveBaseline(opt.BaselinePath, files); err != nil {
		t.Fatal(err)
	}
	out := collect(context.Background(), opt, nil, nil, nil, true)
	if len(out.Findings) != 1 || out.Findings[0].Category != "project-missing" || out.Findings[0].Target != missing {
		t.Fatalf("unexpected findings: %+v", out.Findings)
	}
	if len(out.ProjectFiles) != 2 || !slices.ContainsFunc(out.ProjectFiles, func(file model.OTProjectFile) bool {
		return file.Path == realPath && file.BaselineStatus == "matched"
	}) {
		t.Fatalf("unexpected projects: %+v", out.ProjectFiles)
	}
}

func TestUnreadableSourceAndInvalidBaseline(t *testing.T) {
	dir := t.TempDir()
	parent := filepath.Join(dir, "not-a-dir")
	writeOTFile(t, parent, "")
	badDir := filepath.Join(parent, "unreadable")
	badBaseline := filepath.Join(dir, "baseline.json")
	writeOTFile(t, badBaseline, "null")
	tracker := model.NewSourceTracker()
	shared.WithSourceTracker(tracker, func() {
		out := collectTest(Options{ForceGuard: true, ExtraDirs: []string{badDir}, BaselinePath: badBaseline}, nil, nil)
		if out == nil || !out.Forced || !out.Detected || len(out.Findings) > 0 {
			t.Fatalf("unexpected result: %+v", out)
		}
	})
	for _, path := range []string{badDir, badBaseline} {
		if !slices.ContainsFunc(tracker.List(), func(s model.SourceStatus) bool {
			return s.Source == path && s.Dimension == Part && (s.Incomplete() || s.Status == model.SourceNotFound)
		}) {
			t.Errorf("no recorded failure for %q: %+v", path, tracker.List())
		}
	}
}
