package shared

import (
	"crypto/md5"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/model"
)

func TestDpkgPackageFileVerification(t *testing.T) {
	root := t.TempDir()
	file := func(name, content string) string {
		writeLinuxGapFixture(t, root, name, content)
		return filepath.Join(root, name)
	}
	stock := file("stock.so", "stock")
	changed := file("changed.so", "change")
	unknown := file("unknown.so", "unknown")
	unowned := file("unowned.so", "unowned")
	failed := file("failed.so", "")
	alias := filepath.Join(root, "alias.so")
	if err := os.Symlink(stock, alias); err != nil {
		t.Fatal(err)
	}
	file("info/package:amd64.md5sums", fmt.Sprintf("%x  %s\n%x  %s\n", md5.Sum([]byte("stock")),
		strings.TrimPrefix(stock, "/"), md5.Sum([]byte("stock")), strings.TrimPrefix(changed, "/")))
	calls := make(map[string]int)
	verify := packageVerifier("dpkg", filepath.Join(root, "info"), func(name string, args ...string) (string, model.SourceState, string) {
		path := args[len(args)-1]
		calls[path]++
		switch path {
		case unowned:
			return "dpkg-query: no path found matching pattern " + path, model.SourceNoPermission, ""
		case failed:
			return "", model.SourceNoPermission, "数据库无法读取"
		default:
			return "package:amd64: " + path + "\n", model.SourceRead, ""
		}
	})
	tracker := model.NewSourceTracker()
	src := tracker.Scope(model.DimPersistence, "测试")
	for _, tc := range []struct {
		path string
		want PkgFileStatus
	}{
		{stock, PkgVerified}, {alias, PkgVerified}, {changed, PkgModified},
		{unowned, PkgUnowned}, {unknown, PkgUnknown}, {failed, PkgUnknown}, {filepath.Join(root, "missing"), PkgUnknown},
	} {
		if got := verify(tc.path, src); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.path, got, tc.want)
		}
	}
	if calls[stock] != 1 || calls[alias] != 0 {
		t.Errorf("alias did not reuse cached package evidence: %v", calls)
	}
	dbAssertState(t, tracker.List(), "软件包完整性: "+failed, model.SourceNoPermission)
	dbAssertState(t, tracker.List(), "软件包完整性: "+unknown, model.SourceNotFound)
}

func TestRPMPackageFileVerification(t *testing.T) {
	const path = "/usr/lib/example.so"
	for _, tc := range []struct {
		output string
		state  model.SourceState
		want   PkgFileStatus
	}{
		{"", model.SourceRead, PkgVerified},
		{"S.5......    " + path + "\n", model.SourceNoPermission, PkgModified},
		{"missing     " + path + "\n", model.SourceNoPermission, PkgModified},
		{"S.5......    /usr/lib/unrelated.so\n", model.SourceNoPermission, PkgVerified},
		{"..?...?..    " + path + "\n", model.SourceNoPermission, PkgUnknown},
		{"database could not be opened", model.SourceNoPermission, PkgUnknown},
	} {
		got := verifyRPM(path, func(_ string, args ...string) (string, model.SourceState, string) {
			switch {
			case args[0] == "-Vf" && args[1] == "--noscripts":
				return tc.output, tc.state, ""
			case strings.Contains(args[2], "FILEDIGESTS"):
				return path + "\t0123456789abcdef0123456789abcdef\t4294967295\n", model.SourceRead, ""
			default:
				return "test-package\n", model.SourceRead, ""
			}
		})
		if got.status != tc.want {
			t.Errorf("RPM output %q: got %+v, want %v", tc.output, got, tc.want)
		}
	}
	got := verifyRPM(path, func(_ string, _ ...string) (string, model.SourceState, string) {
		return "file " + path + " is not owned by any package\n", model.SourceNoPermission, ""
	})
	if got.status != PkgUnowned {
		t.Errorf("RPM unowned path: %+v", got)
	}
}

func TestRPMModuleUsrmerge(t *testing.T) {
	root := t.TempDir()
	writeLinuxGapFixture(t, root, "usr/lib/modules/test/module.ko", "stock")
	if err := os.Symlink("usr/lib", filepath.Join(root, "lib")); err != nil {
		t.Fatal(err)
	}
	canonical := filepath.Join(root, "usr/lib/modules/test/module.ko")
	alias := filepath.Join(root, "lib/modules/test/module.ko")
	for _, tc := range []struct {
		output string
		state  model.SourceState
		want   PkgFileStatus
	}{
		{"", model.SourceRead, PkgVerified},
		{"S.5......   " + alias, model.SourceNoPermission, PkgModified},
		{"..?......   " + alias, model.SourceNoPermission, PkgUnknown},
	} {
		got := verifyRPM(canonical, func(_ string, args ...string) (string, model.SourceState, string) {
			switch {
			case args[0] == "-Vf":
				return tc.output, tc.state, ""
			case strings.Contains(args[2], "FILEDIGESTS"):
				return alias + "\t0123456789abcdef0123456789abcdef\t4294967295\n", model.SourceRead, ""
			default:
				return "kernel-modules\n", model.SourceRead, ""
			}
		})
		if got.status != tc.want {
			t.Errorf("RPM output %q: got %+v, want %v", tc.output, got, tc.want)
		}
	}
}

func writeLinuxGapFixture(t *testing.T, root, path, text string) {
	t.Helper()
	path = filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadDpkgOwnedEtcAndRPMParse(t *testing.T) {
	dir := t.TempDir()
	writeLinuxGapFixture(t, dir, "base.list", "/etc\n/etc/adduser.conf\n/usr/bin/true\n")
	writeLinuxGapFixture(t, dir, "cron.list", "/etc/cron.d/e2scrub_all\n")
	writeLinuxGapFixture(t, dir, "ignored.md5sums", "/etc/should-not-load\n")

	owned := loadDpkgOwnedEtc(dir)
	if !owned["/etc/adduser.conf"] || !owned["/etc/cron.d/e2scrub_all"] {
		t.Fatalf("expected owned /etc paths, got %v", owned)
	}
	if owned["/usr/bin/true"] || owned["/etc/should-not-load"] || owned["/etc/cron.d/evil"] {
		t.Fatalf("unexpected paths in owned map: %v", owned)
	}

	rpmOwned := parseOwnedEtcLines("/etc/sudoers\n/usr/bin/sudo\n/etc/pam.d/su\n")
	if !rpmOwned["/etc/sudoers"] || !rpmOwned["/etc/pam.d/su"] || rpmOwned["/usr/bin/sudo"] {
		t.Fatalf("unexpected rpm owned map: %v", rpmOwned)
	}
}
