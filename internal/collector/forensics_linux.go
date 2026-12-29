//go:build linux

package collector

import (
	"os"
	"syscall"
	"time"
)

// forensicRecentDays / normDays / fmtTime / withinDays 已移到 util.go 供双平台共用。

// fileTimes 返回文件的修改时间(mtime)与状态变更时间(ctime)。
// ctime 在文件内容/权限/属主/重命名时更新，且无法用 `touch` 直接伪造；
// 因此红队即便 `touch -r` 回写 mtime 掩盖改动，ctime 仍可能暴露真实篡改时刻。
func fileTimes(path string) (mtime, ctime time.Time, ok bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}, time.Time{}, false
	}
	mtime = fi.ModTime()
	if st, o := fi.Sys().(*syscall.Stat_t); o {
		// 走 Timespec.Unix() 而非直接读 Sec/Nsec：32 位 Linux（386/arm）上这两个字段是 int32，
		// 直接传 time.Unix(int64, int64) 编译不过——老旧国产服务器与嵌入式设备仍在用这些架构。
		ctime = time.Unix(st.Ctim.Unix())
	} else {
		ctime = mtime
	}
	return mtime, ctime, true
}

