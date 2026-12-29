//go:build unix

package collector

import (
	"os"
	"syscall"
)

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
