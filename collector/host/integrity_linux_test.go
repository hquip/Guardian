package host

import (
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"guardian/model"
)

func TestCollectIntegrityPackageSelection(t *testing.T) {
	for _, tt := range []struct {
		name, packages                              string
		state                                       model.SourceState
		hasRPM, hasDpkg, wantRPM, wantDpkg, timeout bool
	}{
		{"empty RPM uses dpkg", "", model.SourceRead, true, true, false, true, false},
		{"populated RPM", "bash\n", model.SourceRead, true, true, true, false, false},
		{"failed RPM query is not empty", "", model.SourceNoPermission, true, true, true, false, false},
		{"dpkg only times out", "", "", false, true, false, true, true},
		{"no tools", "", "", false, false, false, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tr := model.NewSourceTracker()
			var rpm, dpkg bool
			collectIntegrity(tr.Scope(model.DimIntegrity, "测试"), func(name string) (string, error) {
				if name == "rpm" && tt.hasRPM || name == "dpkg" && tt.hasDpkg {
					return name, nil
				}
				return "", exec.ErrNotFound
			}, func(name string, args ...string) (string, model.SourceState, string) {
				if name == "dpkg-query" {
					return "bash: /bin/bash\n", model.SourceRead, ""
				}
				if name != "rpm" {
					t.Fatalf("unexpected command %q", name)
				}
				if args[0] == "-qa" {
					return tt.packages, tt.state, ""
				}
				rpm = true
				return "", model.SourceRead, ""
			}, func(_ ...string) (string, model.SourceState, string) {
				dpkg = true
				if tt.timeout {
					return "", model.SourceHitLimit, "timeout"
				}
				return "", model.SourceRead, ""
			})
			if rpm != tt.wantRPM || dpkg != tt.wantDpkg {
				t.Fatalf("used rpm=%t, dpkg=%t; want rpm=%t, dpkg=%t", rpm, dpkg, tt.wantRPM, tt.wantDpkg)
			}
			if tt.wantDpkg {
				want := model.SourceRead
				if tt.timeout {
					want = model.SourceHitLimit
				}
				dbAssertState(t, tr.List(), "dpkg -V", want)
			}
		})
	}
}

func TestIntegrityDpkgVerifiesOnlyTargetOwners(t *testing.T) {
	for _, tt := range []struct {
		name, body string
		state      model.SourceState
		verify     bool
	}{
		{"owned targets", "coreutils: /bin/ls\nbash: /bin/bash\ncoreutils: /usr/bin/ls\ndpkg-query: no path found matching pattern /usr/bin/bash\n", model.SourceNoPermission, true},
		{"no owners", "dpkg-query: no path found matching pattern /bin/bash\n", model.SourceNoPermission, false},
		{"query timed out", "", model.SourceHitLimit, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			src := model.NewSourceTracker()
			called := false
			got := integrityDpkg([]string{"/bin/bash", "/usr/bin/ls"}, src.Scope(model.DimIntegrity, "测试"),
				func(name string, args ...string) (string, model.SourceState, string) {
					if name != "dpkg-query" || !slices.Equal(args, []string{"-S", "--", "/bin/bash", "/usr/bin/bash", "/usr/bin/ls", "/bin/ls"}) {
						t.Fatalf("query: %s %v", name, args)
					}
					return tt.body, tt.state, ""
				}, func(args ...string) (string, model.SourceState, string) {
					called = true
					if !slices.Equal(args, []string{"-V", "--", "bash", "coreutils"}) {
						t.Fatalf("verify: %v", args)
					}
					return "??5?????? /bin/ls\n??5?????? /usr/bin/unrelated\n", model.SourceRead, ""
				})
			if called != tt.verify || tt.verify && (len(got) != 1 || got[0].Path != "/bin/ls") || !tt.verify && len(got) != 0 {
				t.Fatalf("verify=%t findings=%+v", called, got)
			}
		})
	}
}

func TestIntegrityRPMSource(t *testing.T) {
	top := filepath.Join(t.TempDir(), "top")
	for _, tt := range []struct {
		name, output string
		exit, want   model.SourceState
		items        int
	}{
		{"clean", "", model.SourceRead, model.SourceRead, 0},
		{"missing RPM target", "missing     " + top, model.SourceNoPermission, model.SourceRead, 1},
		{"modified RPM target", "S.5....T.    " + top, model.SourceNoPermission, model.SourceRead, 1},
		{"optional target not installed", "error: file " + top + ": No such file or directory", model.SourceNoPermission, model.SourceRead, 0},
		{"RPM database denied", "error: cannot open Packages database in /var/lib/rpm", model.SourceNoPermission, model.SourceNoPermission, 0},
		{"unreadable target", "..?......    " + top, model.SourceNoPermission, model.SourceNoPermission, 0},
		{"unknown command failure", "", model.SourceNoPermission, model.SourceNoPermission, 0},
		{"timeout", "", model.SourceHitLimit, model.SourceHitLimit, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tr := model.NewSourceTracker()
			got := integrityRPM([]string{top}, tr.Scope(model.DimIntegrity, "测试"), func(_ string, args ...string) (string, model.SourceState, string) {
				if args[len(args)-1] != top {
					t.Fatalf("RPM did not receive missing target: %v", args)
				}
				return tt.output, tt.exit, tt.output
			})
			if len(got) != tt.items {
				t.Fatalf("findings = %+v, want %d", got, tt.items)
			}
			dbAssertState(t, tr.List(), "rpm -V", tt.want)
		})
	}
}
