//go:build windows

package collector

import (
	"os"
	"syscall"
	"time"
)

// statTimes 取出 NTFS $STANDARD_INFORMATION 里的创建 / 访问 / 修改时间。
//
// Windows 没有 Unix ctime 那种「用户态改不动」的时间戳：SetFileTime 能改全部四个 $SI 时间，
// PowerShell 一行就能做到。因此这里拿不到硬参照物，判据只能靠彼此矛盾（mtime 早于创建时间）
// 和篡改工具的形态特征（亚秒位归零、多个时间戳完全一致）。
//
// $FILE_NAME 属性里另有一套时间戳，SetFileTime 改不到它，与 $SI 对比是 Windows 上最可靠的
// timestomping 判据——但要直接解析 $MFT 才能读，属于后续独立能力，不在本文件范围内。
func statTimes(info os.FileInfo) fileTimeSet {
	d, ok := info.Sys().(*syscall.Win32FileAttributeData)
	if !ok {
		return fileTimeSet{Mod: info.ModTime()}
	}
	// Filetime 未填充时 Nanoseconds() 会算出 1601 年（FILETIME 纪元），
	// 由 plausible() 统一按「无数据」剔除，这里不额外判断。
	return fileTimeSet{
		Mod:    info.ModTime(),
		Access: time.Unix(0, d.LastAccessTime.Nanoseconds()),
		Birth:  time.Unix(0, d.CreationTime.Nanoseconds()),
	}
}
