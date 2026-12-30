//go:build linux

package host

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadKysecRuntime(t *testing.T) {
	const permissive = `KySec status: permissive
         exectl  : on
         netctl  : on
         fpro    : on
         kmod    : on
         ppro    : on
selinux status: disable
apparmor status: disable
box status: disable`
	for _, tt := range []struct {
		name, stdout, exit, kernel, want string
	}{
		{"legacy success", "KySec status: Normal", "0", "", "enable"},
		{"disabled CLI exit 2", "KySec status: disable", "2", "0", "disable"},
		{"enforcing CLI exit 3", "KySec status: enforcing", "3", "4", "enable"},
		{"permissive CLI exit 4", permissive, "4", "4", "softmode"},
		{"missing tool disabled", "", "", "0", "disable"},
		{"missing tool enforcing", "", "", "2", "enable"},
		{"missing tool permissive", "", "", "4\n", "softmode"},
		{"unknown kernel status", "", "", "3", ""},
		{"no evidence", "", "", "", ""},
		{"failed tool with stdout", "KySec status: enforcing", "1", "4", "softmode"},
		{"empty tool stdout", "", "4", "2", "enable"},
		{"unrecognized tool stdout", "KySec status: Unknown", "0", "0", "disable"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "getstatus")
			if tt.exit != "" {
				script := "#!/bin/sh\nprintf '%s\\n' '" + tt.stdout + "'\nexit " + tt.exit + "\n"
				if err := os.WriteFile(path, []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
			}
			got := readKysecRuntime(tt.kernel, path)
			if got.Status != tt.want {
				t.Fatalf("status = %q, want %q", got.Status, tt.want)
			}
			if tt.stdout == permissive && (len(got.Unparsed) != 0 || len(got.Modules) != 5 || got.Modules["ppro"] != "on") {
				t.Errorf("V10 SP3 output not parsed: %+v", got)
			}
			if tt.stdout == "KySec status: Unknown" && len(got.Unparsed) != 1 {
				t.Errorf("unknown tool output was lost: %+v", got)
			}
		})
	}
}

func TestKysecDaemonFindings(t *testing.T) {
	const dbus = "/usr/share/dbus-1/system-services/com.kylin.kysec.service"
	for _, tt := range []struct {
		name, binary, running string
		activated             bool
		wantScore             int
	}{
		{"not installed", "", "", false, -1},
		{"legacy missing process", "/usr/sbin/kysecd", "", false, 55},
		{"legacy running", "/usr/sbin/kysecd", "kysecd", false, -1},
		{"modern missing process", "/usr/sbin/kysec-daemon", "", false, 55},
		{"modern running", "/usr/sbin/kysec-daemon", "kysec-daemon", false, -1},
		{"modern D-Bus activation", "/usr/sbin/kysec-daemon", "", true, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := cnSecServiceFindings(func(path string) bool { return path == tt.binary || tt.activated && path == dbus },
				func(proc string) bool { return proc == tt.running })
			if tt.wantScore < 0 {
				if len(got) != 0 {
					t.Fatalf("unexpected findings: %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Location != tt.binary || got[0].Score != tt.wantScore {
				t.Fatalf("findings = %+v, want %s at score %d", got, tt.binary, tt.wantScore)
			}
			if tt.activated && !strings.Contains(got[0].Summary, "D-Bus") {
				t.Errorf("missing D-Bus detail: %+v", got[0])
			}
		})
	}
}
