package collector

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var oldFixtureTime = time.Unix(1, 0)

func TestScanSystemdRoots(t *testing.T) {
	root := t.TempDir()
	vendor := filepath.Join(root, "vendor")
	user := filepath.Join(root, "user")
	for path, body := range map[string]string{
		"vendor/quiet.service":             "[Service]\nExecStart=/usr/bin/true",
		"vendor/odd.service":               "[Service]\nExecReload=/dev/shm/odd",
		"user/job.timer":                   "[Timer]\nOnCalendar=daily",
		"user/job.timer.d/override.conf":   "[Timer]\nOnBootSec=5m\nUnit=custom.service",
		"user/job.service.d/override.conf": "[Service]\nEnvironment=LD_PRELOAD=/opt/example.so",
	} {
		path = filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, oldFixtureTime, oldFixtureTime); err != nil {
			t.Fatal(err)
		}
	}
	missing := filepath.Join(root, "missing")
	if err := os.Symlink(filepath.Join(root, "missing.service"), filepath.Join(vendor, "broken.service")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", filepath.Join(vendor, "masked.service")); err != nil {
		t.Fatal(err)
	}
	tracker := NewSourceTracker()
	items := scanSystemdRoots([]systemdRoot{{path: vendor, vendor: true}, {path: user, user: "demo"}, {path: missing}}, tracker.Scope(DimPersistence, "systemd"))
	if len(items) != 4 {
		t.Fatalf("findings: %+v", items)
	}
	if got := tracker.List(); len(got) != 3 || got[0].Status != SourceRead || got[0].Count != 2 || got[2].Status != SourceNotFound {
		t.Fatalf("statuses: %+v", got)
	}
}

func TestScanSysV(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "rc2.d")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"S90demo", "K90demo", "README"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n/dev/shm/odd\n"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	tracker := NewSourceTracker()
	src := tracker.Scope(DimPersistence, "SysV")
	items := scanSysV([]string{dir, filepath.Join(root, "absent")}, src)
	if len(items) != 1 || items[0].Name != "S90demo" || !strings.Contains(strings.Join(items[0].RiskReasons, " "), "从临时目录启动") ||
		!strings.HasSuffix(items[0].Command, "/S90demo") {
		t.Fatalf("findings: %+v", items)
	}
	if got := tracker.List(); len(got) != 2 || got[0].Count != 1 || got[1].Status != SourceNotFound {
		t.Fatalf("statuses: %+v", got)
	}
	if got := scanSysV(nil, src); len(got) != 0 {
		t.Fatalf("empty input: %+v", got)
	}
}

func TestEffectiveSSHFindings(t *testing.T) {
	static := auditSSHConfigLines("sshd_config", []string{"PermitRootLogin=yes"})
	settings := parseSSHDEffectiveConfig("permitrootlogin yes\nport 22\nauthorizedkeysfile .ssh/authorized_keys /opt/keys\nsubsystem sftp /tmp/sftp-server")
	got := effectiveSSHFindings(settings, static)
	if len(got) != 3 || got[0].RiskScore != 0 || got[1].RiskScore == 0 || got[2].RiskScore == 0 {
		t.Fatalf("findings: %+v", got)
	}
	if got := effectiveSSHFindings(nil, static); len(got) != 0 {
		t.Fatalf("empty input: %+v", got)
	}
}

func TestEffectiveSSHMarksMatchingFileSetting(t *testing.T) {
	static := auditSSHConfigLines("sshd_config", []string{"PermitRootLogin=YES", "PermitRootLogin prohibit-password"})
	got := effectiveSSHFindings(parseSSHDEffectiveConfig("permitrootlogin yes\npermitrootlogin yes"), static)
	if len(got) != 0 || len(static[0].RiskReasons) != 2 || !strings.Contains(static[0].RiskReasons[1], "sshd -T") ||
		static[0].RiskScore != 45 || len(static[1].RiskReasons) != 1 {
		t.Fatalf("static=%+v, effective=%+v", static, got)
	}
}

func TestEffectiveSSHDoesNotConfirmMatchDirectives(t *testing.T) {
	static := auditSSHConfigLines("sshd_config", []string{
		"PasswordAuthentication yes",
		"  mAtCh User analyst",
		"  PasswordAuthentication yes",
		"Match all",
		"  PermitRootLogin yes",
	})
	got := effectiveSSHFindings(parseSSHDEffectiveConfig("passwordauthentication yes\npermitrootlogin yes"), static)
	if len(static) != 5 || static[0].inMatch || !static[2].inMatch || !static[4].inMatch ||
		len(static[0].RiskReasons) != 2 || len(static[2].RiskReasons) != 1 || len(static[4].RiskReasons) != 1 {
		t.Fatalf("static findings: %+v", static)
	}
	if len(got) != 1 || got[0].Location != "sshd -T" || got[0].Command != "permitrootlogin yes" {
		t.Fatalf("effective findings: %+v", got)
	}
}

func TestSystemdUserRoots(t *testing.T) {
	home := filepath.Join(t.TempDir(), "analyst")
	got := make(map[string]systemdRoot)
	for _, root := range systemdRoots([]string{home}) {
		got[root.path] = root
	}
	for path, user := range map[string]string{"/run/systemd/user": "user", filepath.Join(home, ".local/share/systemd/user"): "analyst"} {
		if root := got[path]; root.user != user || root.vendor {
			t.Errorf("%s: %+v", path, root)
		}
	}
}
