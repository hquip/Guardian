package host

import (
	"os"
	"path/filepath"
	"testing"
)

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
