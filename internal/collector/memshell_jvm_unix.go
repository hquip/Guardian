//go:build unix

package collector

import (
	"fmt"
	"os"
	"runtime"
	"syscall"

	"github.com/shirou/gopsutil/v3/process"
)

func setJVMOutputOwner(pid int32, path string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	uid, gid, err := jvmTargetFileOwner(pid)
	if err != nil {
		return err
	}
	return os.Chown(path, uid, gid)
}

func jvmTargetFileOwner(pid int32) (int, int, error) {
	if pid <= 0 {
		return 0, 0, fmt.Errorf("invalid JVM PID: %d", pid)
	}
	target := &process.Process{Pid: pid}
	uids, err := target.Uids()
	if err != nil {
		return 0, 0, err
	}
	gids, err := target.Gids()
	if err != nil {
		return 0, 0, err
	}
	uidIndex, gidIndex := 0, 0
	switch runtime.GOOS {
	case "linux":
		uidIndex, gidIndex = 3, 3 // /proc status lists filesystem IDs fourth.
	case "freebsd", "openbsd":
		uidIndex = 1
	}
	if len(uids) <= uidIndex || len(gids) <= gidIndex || uids[uidIndex] < 0 || gids[gidIndex] < 0 {
		return 0, 0, fmt.Errorf("missing JVM credentials for PID %d", pid)
	}
	return int(uids[uidIndex]), int(gids[gidIndex]), nil
}

func trustedJavaFile(info os.FileInfo) bool {
	return trustedJavaFileForUser(info, os.Geteuid())
}

func trustedJavaFileForUser(info os.FileInfo, euid int) bool {
	if !info.Mode().IsRegular() {
		return false
	}
	if euid != 0 {
		return true
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && info.Mode().Perm()&0o022 == 0
}
