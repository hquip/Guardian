//go:build unix

package collector

import (
	"os"
	"runtime"
	"syscall"
	"testing"
)

func TestJVMTargetFileOwner(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("process credential lookup is tested on Linux and macOS")
	}
	pid := int32(os.Getpid())
	uid, gid, err := jvmTargetFileOwner(pid)
	if err != nil || uid != os.Geteuid() || gid != os.Getgid() {
		t.Fatalf("JVM target owner = %d:%d, %v; want %d:%d", uid, gid, err, os.Geteuid(), os.Getgid())
	}
	if _, _, err := jvmTargetFileOwner(0); err == nil {
		t.Fatal("invalid PID should fail credential lookup")
	}
}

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
