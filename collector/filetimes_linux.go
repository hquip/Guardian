//go:build linux

package collector

import (
	"os"
	"syscall"
	"time"
)

// statTimes 取出 Linux 能提供的三个时间戳。
//
// 与本包既有的 fileTimes(path) 分工：那个按路径 stat，供 ssh/conffiles 等维度对少数硬编码
// 路径做 mtime/ctime 比对；这个复用目录遍历已经拿到的 os.FileInfo，不额外产生系统调用，
// 供全量文件时间线对每个文件做篡改判定（那条路径上多一次 stat 就是几万次 IO）。
//
// ext4/xfs 磁盘上其实还有 btime（创建时间），但只能经 statx(2) 读到，Go 标准库的 Stat_t
// 不含该字段，故留空。真正有价值的是 Ctim：任何写 mtime 的调用（含 utimes/touch）都会顺带
// 把 ctime 刷成当前时间，用户态无法把它设回过去——这让 mtime 与 ctime 的矛盾成为时间戳篡改
// 的硬证据，见 timestompSignals。
func statTimes(info os.FileInfo) fileTimeSet {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileTimeSet{Mod: info.ModTime()}
	}
	// 用 Timespec.Unix() 而不是直接读 Sec/Nsec：32 位架构上这两个字段是 int32，
	// 直接传给 time.Unix(int64, int64) 编译不过。
	asec, ansec := st.Atim.Unix()
	csec, cnsec := st.Ctim.Unix()
	return fileTimeSet{
		Mod:    info.ModTime(),
		Access: time.Unix(asec, ansec),
		Change: time.Unix(csec, cnsec),
	}
}
