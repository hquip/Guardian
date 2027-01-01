//go:build linux

package persistence

import (
	"os"
	"testing"
	"time"
)

func TestUnsafeSSHFileMode(t *testing.T) {
	for _, tt := range []struct {
		name                  string
		mode                  os.FileMode
		uid                   uint32
		privateKey, keysGroup bool
		unsafe                bool
	}{
		{"stock ssh_keys", 0640, 0, true, true, false},
		{"stock owner-only", 0600, 0, true, false, false},
		{"unknown group", 0640, 0, true, false, true},
		{"non-root owner", 0640, 1000, true, true, true},
		{"group writable", 0660, 0, true, true, true},
		{"group executable", 0650, 0, true, true, true},
		{"world readable", 0644, 0, true, true, true},
		{"symlink", 0640 | os.ModeSymlink, 0, true, true, true},
		{"public configuration", 0644, 0, false, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := unsafeSSHFileMode(tt.mode, tt.uid, tt.privateKey, tt.keysGroup); got != tt.unsafe {
				t.Errorf("unsafe = %t, want %t", got, tt.unsafe)
			}
		})
	}
}

func TestSSHConfigTimeRiskRelabel(t *testing.T) {
	boot := time.Now().Truncate(time.Second).Add(-time.Hour)
	ctime := boot.Add(-2 * time.Second)
	mtime := boot.Add(-time.Minute)
	for _, tt := range []struct {
		name            string
		labeled, unsafe bool
		ctime, mtime    time.Time
		boots           []time.Time
		want            int
	}{
		{"boot relabel", true, false, ctime, mtime, []time.Time{boot}, 35},
		{"no label", false, false, ctime, mtime, []time.Time{boot}, 60},
		{"label without boot evidence", true, false, ctime, mtime, nil, 60},
		{"isolated ctime", true, false, ctime.Add(time.Nanosecond), mtime, []time.Time{boot}, 60},
		{"later timestomp", true, false, boot.Add(time.Minute), mtime, []time.Time{boot}, 60},
		{"recent write before ctime", true, false, ctime, ctime.Add(-3 * time.Second), []time.Time{boot}, 60},
		{"unsafe mode or owner", true, true, ctime, mtime, []time.Time{boot}, 120},
	} {
		t.Run(tt.name, func(t *testing.T) {
			files := []sshConfigFileTime{
				{path: "/etc/ssh/sshd_config", mtime: tt.mtime, ctime: tt.ctime, unsafe: tt.unsafe, labeled: tt.labeled},
				{path: "/etc/ssh/ssh_host_rsa_key", mtime: mtime, ctime: ctime, labeled: true},
				{path: "/etc/ssh/ssh_host_ed25519_key", mtime: mtime, ctime: ctime, labeled: true},
			}
			if got := sshConfigTimeRisk(files[0], 30, sshBootRelabels(files, tt.boots)[0]); got.Score != tt.want {
				t.Errorf("score = %d, want %d (%v)", got.Score, tt.want, got.Reasons)
			}
		})
	}
}

func TestSSHBootTimes(t *testing.T) {
	body := "reboot   system boot  4.19.90-89.11.v2 2026-12-30T16:30:02+00:00 - 2026-12-30T16:38:00+00:00  (00:07)\n" +
		"reboot system boot kernel malformed-time\n" +
		"root pts/0 console 2026-12-30T16:30:02+00:00\n"
	if got := sshBootTimes(body); len(got) != 1 || !got[0].Equal(time.Date(2026, 12, 30, 16, 30, 2, 0, time.UTC)) {
		t.Errorf("boot times = %v", got)
	}
	if got := sshBootTimes(""); len(got) != 0 {
		t.Errorf("empty input: got %v", got)
	}
}
