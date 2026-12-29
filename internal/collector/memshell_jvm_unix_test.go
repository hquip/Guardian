//go:build unix

package collector

import (
	"os"
	"syscall"
	"testing"
)

type javaTestFileInfo struct {
	os.FileInfo
	mode  os.FileMode
	owner uint32
}

func (f javaTestFileInfo) Mode() os.FileMode { return f.mode }
func (f javaTestFileInfo) Sys() any          { return &syscall.Stat_t{Uid: f.owner} }

func TestTrustedJavaFileForRoot(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mode  os.FileMode
		owner uint32
		want  bool
	}{
		{"root-owned", 0o755, 0, true},
		{"group-writable", 0o775, 0, false},
		{"other-writable", 0o646, 0, false},
		{"non-root owner", 0o755, 65534, false},
		{"not a regular file", os.ModeDir | 0o755, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := trustedJavaFileForUser(javaTestFileInfo{mode: tc.mode, owner: tc.owner}, 0); got != tc.want {
				t.Errorf("file mode %v, owner %d: trusted = %v, want %v", tc.mode, tc.owner, got, tc.want)
			}
		})
	}
}
