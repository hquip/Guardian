package collector

import (
	"encoding/binary"
	"time"
)

// Windows FILETIME 的换算。不带平台标签、且配了测试，是因为纪元换算属于
// 「错了不报错、只是全错」的一类：把 1601 年基准漏掉，得到的仍然是一个格式
// 完全正常的时间串，只是每个都偏了 369 年。
//
// 报告里的时间是取证结论的骨架——USB 接入、文件删除、程序执行都靠它排序并汇入
// 攻击时间线。而这些解析代码只在 Windows 上编译，不拆出来就只能靠上真机肉眼核对。

// filetimeEpochDiff 1601-01-01 到 1970-01-01 之间的 100ns 间隔数。
const filetimeEpochDiff = 116444736000000000

// filetimeToTime 把 8 字节小端 FILETIME 解析为 time.Time（UTC）。
//
// ok 为 false 表示这个值不可用：长度不足，或者落在纪元零点——未填充的 FILETIME
// 字段是全零，直接换算会得到 1601 年。这种值混进时间线会把整条时间轴的跨度
// 拉到几百年，真实事件全被压成一个点，等于毁掉时间线这个维度。
func filetimeToTime(b []byte) (time.Time, bool) {
	if len(b) < 8 {
		return time.Time{}, false
	}
	return filetimeUint64ToTime(binary.LittleEndian.Uint64(b[:8]))
}

// filetimeUint64ToTime 同 filetimeToTime，输入已是解好的 uint64
// （注册表里同一个值有时以 REG_QWORD 返回，见 execart2_windows.go 对 LastAccessTime 的处理）。
func filetimeUint64ToTime(ft uint64) (time.Time, bool) {
	if ft <= filetimeEpochDiff {
		return time.Time{}, false
	}
	d := ft - filetimeEpochDiff
	return time.Unix(int64(d/1e7), int64(d%1e7)*100).UTC(), true
}

// filetimeToStr 把 8 字节小端 FILETIME 转为本地时区的可读时间串，无法解析时返回空串。
// 报告面向本机使用者，所以按本地时区渲染。
func filetimeToStr(b []byte) string {
	t, ok := filetimeToTime(b)
	if !ok {
		return ""
	}
	return fmtLocalTime(t)
}

// fmtLocalTime 统一报告里的时间渲染格式（本地时区，精确到秒）。
func fmtLocalTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Local().Format("2006-01-02 15:04:05")
}
