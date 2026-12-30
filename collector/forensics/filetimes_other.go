//go:build !linux && !windows

package forensics

import "os"

// statTimes：其它 Unix 只保证拿得到 mtime。
// darwin 的 Stat_t 有 Birthtimespec、BSD 系有 Ctimespec，但本项目不以它们为编译目标，
// 不为未验证的平台写取不到反馈的代码——缺少参照物时 timestompSignals 会自动只保留
// 形态类判据。
func StatTimes(info os.FileInfo) FileTimeSet {
	return FileTimeSet{Mod: info.ModTime()}
}
