package persistence

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"guardian/model"
)

var oldFixtureTime = time.Unix(1, 0)

func TestScanSystemdRoots(t *testing.T) {
	root := t.TempDir()
	vendor := filepath.Join(root, "vendor")
	user := filepath.Join(root, "user")
	for path, body := range map[string]string{
		"vendor/quiet.service":             "[Service]\nExecStart=/usr/bin/true",
		"vendor/odd.service":               "[Service]\nExecReload=/dev/shm/odd",
		"vendor/quiet.timer":               "[Timer]\nOnBootSec=10m",
		"vendor/service.d/override.conf":   "[Service]\nEnvironment=LD_PRELOAD=/opt/demo.so",
		"user/timer.d/override.conf":       "[Timer]\nOnBootSec=1m",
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
	tracker := model.NewSourceTracker()
	items := scanSystemdRoots([]systemdRoot{{path: vendor, vendor: true}, {path: user, user: "demo"}, {path: missing}}, tracker.Scope(model.DimPersistence, "systemd"))
	if len(items) != 8 {
		t.Fatalf("findings: %+v", items)
	}
	addPersistenceModTimes(items)
	for _, item := range items {
		if item.ModUnix != oldFixtureTime.Unix() {
			t.Errorf("%s mtime = %d, want %d", item.Location, item.ModUnix, oldFixtureTime.Unix())
		}
	}
	missingItem := []model.PersistenceItem{{Location: missing}, {Location: vendor}}
	addPersistenceModTimes(missingItem)
	for _, item := range missingItem {
		if item.ModUnix != 0 {
			t.Errorf("%s unexpectedly has a file mtime: %d", item.Location, item.ModUnix)
		}
	}
	want := map[string]string{
		"quiet.service": "ExecStart=/usr/bin/true",
		"quiet.timer":   "OnBootSec=10m; Unit=quiet.service",
		"service":       "Environment=[值已隐藏]",
		"timer":         "OnBootSec=1m; Unit 未在此片段指定",
	}
	for _, item := range items {
		if command, ok := want[item.Name]; ok && item.Command == command {
			delete(want, item.Name)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing expected findings: %v", want)
	}
	if got := tracker.List(); len(got) != 3 || got[0].Status != model.SourceRead || got[0].Count != 4 || got[2].Status != model.SourceNotFound {
		t.Fatalf("statuses: %+v", got)
	}
}

func TestVendorServiceInventoryKeepsAllReadServicesAndTimers(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 101; i++ {
		path := filepath.Join(dir, strconv.Itoa(i)+".service")
		writeLinuxGapFixture(t, dir, filepath.Base(path), "[Service]\nExecStart=/usr/bin/true")
		if err := os.Chtimes(path, oldFixtureTime, oldFixtureTime); err != nil {
			t.Fatal(err)
		}
	}
	writeLinuxGapFixture(t, dir, "z.service", "[Service]\nExecStart=/dev/shm/demo")
	writeLinuxGapFixture(t, dir, "zz.service", "[Service]\nExecStart=/usr/bin/true")
	writeLinuxGapFixture(t, dir, "z.timer", "[Timer]\nOnCalendar=daily")
	tracker := model.NewSourceTracker()
	items := scanSystemdRoots([]systemdRoot{{path: dir, vendor: true}}, tracker.Scope(model.DimPersistence, "systemd"))
	if len(items) != 104 || items[0].Name != "z.timer" || items[1].Name != "z.service" || items[1].RiskScore == 0 || items[2].Name != "zz.service" || items[2].RiskScore != 0 {
		t.Fatalf("unexpected vendor output (%d items): %.3v", len(items), items)
	}
	if got := tracker.List(); len(got) != 1 || got[0].Status != model.SourceRead || got[0].Count != 104 {
		t.Fatalf("status: %+v", got)
	}
}

func TestVendorServiceInventoryCountsDistinctTargets(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 100; i++ {
		writeLinuxGapFixture(t, dir, strconv.Itoa(i)+".service", "[Service]\nExecStart=/usr/bin/true")
	}
	for _, group := range []string{"boot.target.wants", "multi-user.target.wants", "network.target.requires"} {
		path := filepath.Join(dir, group)
		if err := os.Mkdir(path, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../0.service", filepath.Join(path, "0.service")); err != nil {
			t.Fatal(err)
		}
	}
	tracker := model.NewSourceTracker()
	items := scanSystemdRoots([]systemdRoot{{path: dir, vendor: true}}, tracker.Scope(model.DimPersistence, "systemd"))
	if len(items) != 100 {
		t.Fatalf("got %d services, want 100", len(items))
	}
	seen := make(map[string]bool)
	for _, item := range items {
		if seen[item.Name] {
			t.Fatalf("unexpected duplicate: %+v", item)
		}
		seen[item.Name] = true
	}
	if got := tracker.List(); len(got) != 1 || got[0].Status != model.SourceRead || got[0].Count != 100 {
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
	tracker := model.NewSourceTracker()
	src := tracker.Scope(model.DimPersistence, "SysV")
	items := scanSysV([]string{dir, filepath.Join(root, "absent")}, src)
	if len(items) != 1 || items[0].Name != "S90demo" || !strings.Contains(strings.Join(items[0].RiskReasons, " "), "从临时目录启动") ||
		!strings.HasSuffix(items[0].Command, "/S90demo") {
		t.Fatalf("findings: %+v", items)
	}
	if got := tracker.List(); len(got) != 2 || got[0].Count != 1 || got[1].Status != model.SourceNotFound {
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

func TestScanSystemdRootsReportsRepeatedHomeSourcesOnce(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "analyst")
	alias := filepath.Join(base, "alias")
	unitDir := filepath.Join(home, ".config/systemd/user")
	if err := os.MkdirAll(unitDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unitDir, "example.service"), []byte("[Service]\nExecStart=/usr/bin/true"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(home, alias); err != nil {
		t.Fatal(err)
	}
	roots := systemdRoots([]string{home, home, home + "/.", alias, alias})
	roots = append(roots, systemdRoot{path: unitDir + "/."})
	tracker := model.NewSourceTracker()
	items := scanSystemdRoots(roots, tracker.Scope(model.DimPersistence, "systemd"))
	aliasDir := filepath.Join(alias, ".config/systemd/user")
	want := map[string]model.SourceState{
		unitDir:  model.SourceRead,
		aliasDir: model.SourceRead,
		filepath.Join(home, ".local/share/systemd/user"):  model.SourceNotFound,
		filepath.Join(alias, ".local/share/systemd/user"): model.SourceNotFound,
	}
	for _, status := range tracker.List() {
		if !strings.HasPrefix(status.Source, base+"/") {
			continue
		}
		if expected, ok := want[status.Source]; !ok || expected != status.Status {
			t.Fatalf("duplicate or unexpected status: %+v", status)
		}
		delete(want, status.Source)
	}
	if len(want) != 0 {
		t.Fatalf("missing statuses: %v", want)
	}
	matches := 0
	for _, item := range items {
		if item.Location == filepath.Join(unitDir, "example.service") {
			matches++
		}
	}
	if matches != 1 {
		t.Fatalf("got %d findings for the same unit, want 1", matches)
	}
}
