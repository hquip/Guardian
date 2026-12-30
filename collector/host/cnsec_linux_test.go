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

func TestProcRunningIn(t *testing.T) {
	proc := t.TempDir()
	for _, tt := range []struct{ pid, comm, exe string }{
		{"1", "auditd", ""},
		{"2", "deepin-elf-veri", "/usr/sbin/deepin-elf-verify"},
		{"3", "another-long-pr", ""},
		{"4", "another-long-pr", "/usr/sbin/another-long-process"},
		{"not-a-pid", "rsyslogd", ""},
	} {
		dir := filepath.Join(proc, tt.pid)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "comm"), []byte(tt.comm+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if tt.exe != "" {
			if err := os.Symlink(tt.exe, filepath.Join(dir, "exe")); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, want := range map[string]bool{
		"auditd": true, "deepin-elf-verify": true, "another-long-process": true,
		"another-long-program": false, "rsyslogd": false,
	} {
		if got := procRunningIn(proc, name); got != want {
			t.Errorf("procRunningIn(%q) = %t, want %t", name, got, want)
		}
	}
	if procRunningIn(filepath.Join(proc, "missing"), "auditd") {
		t.Fatal("missing proc directory yielded a match")
	}
}

func TestReadElfVerify(t *testing.T) {
	for _, tt := range []struct {
		name, want     string
		config, kernel map[string]string
	}{
		{"live UOS", "status=14 mode=1 kernel_status=1 kernel_version=1",
			map[string]string{"status": "14\n", "mode": "1"}, map[string]string{"status": "1", "version": "1"}},
		{"configuration only", "status=14 mode=1", map[string]string{"status": "14", "mode": "1"}, nil},
		{"kernel without version", "kernel_status=1", nil, map[string]string{"status": "1"}},
		{"version without readable status", "kernel_status=未读到 kernel_version=1", nil, map[string]string{"version": "1"}},
		{"no sources", "", nil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			config, kernel := filepath.Join(root, "config"), filepath.Join(root, "kernel")
			for dir, files := range map[string]map[string]string{config: tt.config, kernel: tt.kernel} {
				if files == nil {
					continue
				}
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				for name, content := range files {
					if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			f := readElfVerify(config, kernel)
			if f.Summary != tt.want || f.Score != 0 {
				t.Fatalf("finding = %+v, want summary %q and no risk", f, tt.want)
			}
		})
	}
}
