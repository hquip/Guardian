package shared

import (
	"os"
	"strconv"
	"syscall"
)

func LinuxFileOwner(info os.FileInfo) string {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if st.Uid == 0 {
			return "root"
		}
		return "uid=" + strconv.FormatUint(uint64(st.Uid), 10)
	}
	return ""
}
