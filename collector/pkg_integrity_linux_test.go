package collector

import (
	"crypto/md5"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	verify := packageVerifier("dpkg", filepath.Join(root, "info"), func(name string, args ...string) (string, SourceState, string) {
		path := args[len(args)-1]
		calls[path]++
		switch path {
		case unowned:
			return "dpkg-query: no path found matching pattern " + path, SourceNoPermission, ""
		case failed:
			return "", SourceNoPermission, "数据库无法读取"
		default:
			return "package:amd64: " + path + "\n", SourceRead, ""
		}
	})
	tracker := NewSourceTracker()
	src := tracker.Scope(DimPersistence, "测试")
	for _, tc := range []struct {
		path string
		want pkgFileStatus
	}{
		{stock, pkgVerified}, {alias, pkgVerified}, {changed, pkgModified},
		{unowned, pkgUnowned}, {unknown, pkgUnknown}, {failed, pkgUnknown}, {filepath.Join(root, "missing"), pkgUnknown},
	} {
		if got := verify(tc.path, src); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.path, got, tc.want)
		}
	}
	if calls[stock] != 1 || calls[alias] != 0 {
		t.Errorf("alias did not reuse cached package evidence: %v", calls)
	}
	dbAssertState(t, tracker.List(), "软件包完整性: "+failed, SourceNoPermission)
	dbAssertState(t, tracker.List(), "软件包完整性: "+unknown, SourceNotFound)
}

func TestRPMPackageFileVerification(t *testing.T) {
	const path = "/usr/lib/example.so"
	for _, tc := range []struct {
		output string
		state  SourceState
		want   pkgFileStatus
	}{
		{"", SourceRead, pkgVerified},
		{"S.5......    " + path + "\n", SourceNoPermission, pkgModified},
		{"missing     " + path + "\n", SourceNoPermission, pkgModified},
		{"S.5......    /usr/lib/unrelated.so\n", SourceNoPermission, pkgVerified},
		{"..?...?..    " + path + "\n", SourceNoPermission, pkgUnknown},
		{"database could not be opened", SourceNoPermission, pkgUnknown},
	} {
		got := verifyRPM(path, func(_ string, args ...string) (string, SourceState, string) {
			switch {
			case args[0] == "-Vf" && args[1] == "--noscripts":
				return tc.output, tc.state, ""
			case strings.Contains(args[2], "FILEDIGESTS"):
				return path + "\t0123456789abcdef0123456789abcdef\t4294967295\n", SourceRead, ""
			default:
				return "test-package\n", SourceRead, ""
			}
		})
		if got.status != tc.want {
			t.Errorf("RPM output %q: got %+v, want %v", tc.output, got, tc.want)
		}
	}
	got := verifyRPM(path, func(_ string, _ ...string) (string, SourceState, string) {
		return "file " + path + " is not owned by any package\n", SourceNoPermission, ""
	})
	if got.status != pkgUnowned {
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
		state  SourceState
		want   pkgFileStatus
	}{
		{"", SourceRead, pkgVerified},
		{"S.5......   " + alias, SourceNoPermission, pkgModified},
		{"..?......   " + alias, SourceNoPermission, pkgUnknown},
	} {
		got := verifyRPM(canonical, func(_ string, args ...string) (string, SourceState, string) {
			switch {
			case args[0] == "-Vf":
				return tc.output, tc.state, ""
			case strings.Contains(args[2], "FILEDIGESTS"):
				return alias + "\t0123456789abcdef0123456789abcdef\t4294967295\n", SourceRead, ""
			default:
				return "kernel-modules\n", SourceRead, ""
			}
		})
		if got.status != tc.want {
			t.Errorf("RPM output %q: got %+v, want %v", tc.output, got, tc.want)
		}
	}
}
