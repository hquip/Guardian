package forensics

import (
	"fmt"
	"os"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// fileTimeSet 一个文件在当前平台上能读到的原始时间戳。
//
// 平台差异由 statTimes 的三个实现吸收：Linux 给得出 inode ctime 但给不出创建时间，
// Windows 恰好相反。判据这边按「哪个字段有效」分支，不假设平台。
type FileTimeSet struct {
	Mod    time.Time // mtime：内容最后修改时间，也是文件时间线排序的依据
	Access time.Time // atime：最后访问时间（noatime 挂载下可能长期不更新）
	Change time.Time // Linux inode ctime：元数据变更时间，用户态无法设回过去
	Birth  time.Time // Windows NTFS 创建时间（$STANDARD_INFORMATION）
}

const (
	// 允许的时钟偏差。虚拟机休眠恢复、NTP 未同步、跨时区搬运的磁盘都会让时间戳略微「超前」，
	// 阈值太小会把这些正常情况当成篡改。
	timestompClockSkew = 24 * time.Hour
	// mtime 与 ctime 的差距阈值。低于此值的差距日常操作就能造成（chmod/chown/rename 都只动
	// ctime），没有指示意义。
	timestompCtimeGap = 7 * 24 * time.Hour
	// Windows 下 mtime 早于创建时间的容差。复制文件天然产生小幅倒挂，取 1 小时滤掉噪声。
	timestompBirthGap = time.Hour
	// mtime 晚于 ctime 的容差。正常写入这两者几乎同时落盘，只留一分钟余量。
	timestompInverseGap = time.Minute
	// 「强证据」门槛：达到这个分数说明矛盾无法用搬运、解包之类的日常操作解释。
	// 这类文件即便本身不是脚本/可执行文件也要收进时间线——正常业务不会去伪造文件时间戳。
	timestompStrongScore = 40
)

// plausible 判断时间戳是否落在「真实文件系统时间」的合理区间。
//
// Windows 的 FILETIME 零值换算成 Unix 时间是 1601 年，Linux 未填充的字段是 1970 年，
// 这些是「没有数据」而非「时间很早」，拿去做差值比较只会凭空造出几十年的差距。
func plausible(t time.Time) bool {
	if t.IsZero() {
		return false
	}
	y := t.Year()
	return y >= 1981 && y <= 2200
}

// epochLike 判断时间戳是否被清成了纪元附近的值。
// timestomp 类工具「清零」时间戳会留下 1970-01-01（Unix 纪元）或 1601-01-01（NTFS 纪元），
// 这两个值不可能由正常的文件写入产生。
func epochLike(t time.Time) bool {
	if t.IsZero() {
		return false
	}
	y := t.Year()
	return y <= 1980
}

// timestompSignals 检出时间戳篡改（MITRE ATT&CK T1070.006 Indicator Removal: Timestomp）
// 的迹象，返回附加风险分与人类可读的理由。
//
// 为什么这个检测对本工具是刚需：文件时间线、攻击时间线、以及应急 SOP 里的 find -mtime 排查
// 全部以 mtime 为准绳，而 mtime 是攻击者一次 utimes(2) / SetFileTime 调用就能改掉的。不检测
// 就等于默认时间线说的都是真话——被篡改之后不是「少一条线索」，而是整条时间线在给出错误结论，
// 比缺功能更危险。
//
// 判据分两类：一是时间戳之间的逻辑矛盾（需要一个攻击者改不动的参照物，Linux 的 ctime 就是），
// 二是篡改工具留下的形态特征（亚秒位归零、多个时间戳完全相同）。第二类误报率高，只给低分，
// 靠与第一类叠加才够定性。
//
// 返回值里的 modUntrusted 与 score 回答的是两个不同问题，不能合并成一个分数：
//   - modUntrusted：mtime 与改不动的时间戳存在实质矛盾，这个文件的 mtime 不能再当时间依据用。
//   - score：这件事有多可疑。
//
// 两者会分叉，而分叉恰恰是必须区分它们的原因。Windows 上从 U 盘复制进来的文件，mtime 是源文件
// 的（可能一年前）、创建时间是刚刚——mtime 完全不可信（该按创建时间看它），但这不是攻击。
// 若只用一个分数表达，为压住这类噪音把权重调低，就会让「mtime 被抹成一年前」这个最常见的
// timestomping 场景在 Windows 上一条都检不出来（Windows 没有 ctime 那种硬参照物，这是唯一判据）。
//
// pkgManaged 表示文件位于包管理器接管的系统目录。dpkg/rpm 从 tar 解包时保留归档里的 mtime、
// 安装时刻才写 inode，于是「mtime 比 ctime 早几个月」在 /usr/bin 下遍地都是。这类路径既降权也
// 不置 modUntrusted，否则每次系统更新后整个 /usr/bin 都会涌进时间线，真信号被淹掉；那里的
// 文件替换由 integrity 维度专门负责校验。
func timestompSignals(ts FileTimeSet, now time.Time, pkgManaged bool) (score int, reasons []string, modUntrusted bool) {
	var r shared.RiskAccumulator
	mod := ts.Mod

	// —— 判据一组：不可能由正常写入产生的 mtime 取值 ——
	future := plausible(mod) && mod.After(now.Add(timestompClockSkew))
	switch {
	case epochLike(mod):
		r.Add(45, "修改时间被清为纪元值（"+mod.Format("2006-01-02")+"）：文件系统不会写出这种时间，是时间戳被清零的痕迹")
		modUntrusted = true
	case future:
		r.Add(50, fmt.Sprintf("修改时间位于未来（%s，超出本机时间 %s）：正常写入不产生未来时间戳，通常是人为设置或系统时钟被回拨",
			mod.Format("2006-01-02 15:04:05"), HumanDuration(mod.Sub(now))))
		modUntrusted = true
	}

	// —— 判据二组：与不可篡改参照物的矛盾（Linux ctime） ——
	// utimes/touch 能改 mtime 与 atime，但改动本身会把 ctime 刷成当前时间，用户态无法把 ctime
	// 设回过去。所以 mtime 与 ctime 的矛盾是这里最硬的证据。
	if plausible(ts.Change) && plausible(mod) {
		if gap := ts.Change.Sub(mod); gap > timestompCtimeGap {
			if pkgManaged {
				r.Add(10, "修改时间比 inode 变更时间(ctime)早 "+HumanDuration(gap)+
					"；该文件在包管理器目录下，解包安装本身就会造成这种倒挂，需结合完整性校验判断")
			} else {
				r.Add(40, "修改时间比 inode 变更时间(ctime)早 "+HumanDuration(gap)+
					"：ctime 无法用 touch/utimes 改回过去，这个矛盾说明 mtime 被显式设置过（tar 解包亦会如此）")
				modUntrusted = true
			}
		} else if !future && mod.Sub(ts.Change) > timestompInverseGap {
			// mtime 晚于 ctime：正常操作下写内容会同时刷新两者，ctime 不可能落后。
			// 排除 future 分支避免与上面重复计分（把 mtime 设成未来必然同时触发两条）。
			r.Add(45, "修改时间晚于 inode 变更时间(ctime) "+HumanDuration(mod.Sub(ts.Change))+
				"：正常写入下 ctime 不会落后于 mtime，该逆序是 mtime 被显式设置的证据")
			modUntrusted = true
		}
	}

	// —— 判据三组：与创建时间的矛盾（Windows NTFS btime） ——
	// 分值刻意压低：复制搬入也会让 mtime 早于创建时间，这本身不是攻击。但无论哪种解释，
	// 创建时间都证明该文件是近期才出现在这台机器上的，mtime 说的「很旧」已经不作数——
	// 所以低分照样置 modUntrusted，让它进时间线并改按创建时间排列。
	// 应急排查里「刚出现在本机的可执行文件」正是要看的东西，不管它自称多老。
	if plausible(ts.Birth) && plausible(mod) {
		if gap := ts.Birth.Sub(mod); gap > timestompBirthGap {
			r.Add(20, "修改时间比创建时间早 "+HumanDuration(gap)+
				"：文件系近期才出现在本机（从别处复制搬入会保留原 mtime），也可能是时间戳被篡改；"+
				"该文件的时间应以创建时间为准")
			modUntrusted = true
		}
	}

	// —— 判据四组：篡改工具留下的形态特征 ——
	// 文件系统按纳秒（NTFS 按 100ns）存时间戳，正常写入的亚秒位是随机的；而 touch -t、
	// os.utime(整数)、timestomp -z 之类设置出来的时间恰好落在整秒上。单条命中说明不了什么
	// （tar/zip 归档只存秒精度，解包出来同样整齐），但和上面的矛盾叠加就有分量。
	valid := make([]time.Time, 0, 4)
	for _, t := range []time.Time{mod, ts.Access, ts.Change, ts.Birth} {
		if plausible(t) {
			valid = append(valid, t)
		}
	}
	//
	// 这一组一律不置 modUntrusted：亚秒位归零只是「像手工设置的」，并不与任何改不动的时间戳
	// 矛盾，不足以否定 mtime。分值也压在强证据门槛以下，靠与上面的矛盾类判据叠加才有分量，
	// 否则每解开一个 tarball 都会满屏告警。
	if len(valid) >= 2 && allWholeSecond(valid) {
		if allEqual(valid) {
			r.Add(20, "全部时间戳被设为同一个整秒值（"+mod.Format("2006-01-02 15:04:05")+
				"）：一次性覆写所有时间戳是 timestomp 类工具的典型指纹（tar/zip 解包亦会如此）")
		} else {
			r.Add(12, "所有时间戳的亚秒位均为 0：手工 touch/utimes 设置的特征（tar/zip 解包亦如此）")
		}
	}

	_, score, reasons = r.Result()
	return score, reasons, modUntrusted
}

// allWholeSecond 判断时间戳是否全部落在整秒上（亚秒位为 0）。
func allWholeSecond(ts []time.Time) bool {
	for _, t := range ts {
		if t.Nanosecond() != 0 {
			return false
		}
	}
	return true
}

// allEqual 判断时间戳是否全部相同。
func allEqual(ts []time.Time) bool {
	for _, t := range ts[1:] {
		if !t.Equal(ts[0]) {
			return false
		}
	}
	return true
}

// trustedTime 从时间戳集合里挑出相对最可信的那个，并返回它的中文来源说明。
//
// 「相对」是关键：Linux 的 ctime 用户态确实改不动（改 mtime 反而会刷新它），可信度高；
// Windows 的创建时间 SetFileTime 能改，只是攻击者常常只改 mtime 而漏掉它，属于经验性可信。
// 两者都取不到时返回 false，调用方应继续以 mtime 为准并说明这一点。
func trustedTime(ts FileTimeSet) (time.Time, string, bool) {
	if plausible(ts.Change) {
		return ts.Change, "inode 变更时间(ctime)", true
	}
	if plausible(ts.Birth) {
		return ts.Birth, "创建时间", true
	}
	return time.Time{}, "", false
}

// applyTimestompSignals 跑时间戳判据、把结果并入风险，并在 mtime 被判定不可信时
// 把可信时间写进条目。
//
// 存在的理由是「跑判据」和「标记 mtime 不可信」这两件事必须一起做，而它们分开写过一次
// 就出过问题：敏感配置时间线两侧都只 merge 了分数、把 modUntrusted 丢给了 `_`，于是
// 判据正确地认出了时间回写、报告里也写着「mtime 被显式设置过」，可 BuildTimeline 那边
// 看 item.Timestomp 仍是 false，照着被伪造的 mtime 把事件排进攻击时间线——分析员据此
// 划出的入侵窗口整体偏掉，而这恰恰是攻击者改时间戳想要的效果。
//
// 调用方在构造好条目的基础字段后、r.result() 之前调用。
func ApplyTimestompSignals(item *model.FileTimelineItem, r *shared.RiskAccumulator, times FileTimeSet, now time.Time, pkgManaged bool) {
	score, reasons, modUntrusted := timestompSignals(times, now, pkgManaged)
	if score > 0 {
		r.Merge(score, reasons)
	}
	// 只在 mtime 确实与改不动的时间戳矛盾时置位：形态类特征（亚秒位归零）tar 解包也会有，
	// 拿它去标红会让界面上的告警失去意义。与 CollectFileTimeline 同一条线。
	trust, trustSrc, hasTrust := trustedTime(times)
	if modUntrusted && hasTrust {
		item.Timestomp = true
		item.TrustTime = shared.FmtTime(trust)
		item.TrustUnix = trust.Unix()
		item.TrustSource = trustSrc
	}
}

// recentByTrustedTime 在 mtime 落在回溯窗口之外时，用相对可信的时间戳再判一次是否「近期动过」。
//
// 这是 timestomping 检测能起作用的前提。CollectFileTimeline 原本只按 mtime 过滤，攻击者把
// mtime 改成一年前，文件就在目录遍历那一步被直接丢掉，后面所有判据都没机会跑——排查越依赖
// 时间线，这条漏洞越致命。
//
// 只读 os.FileInfo 已缓存的 stat 结果，不产生额外系统调用，对遍历性能没有影响。
func RecentByTrustedTime(info os.FileInfo, cutoff time.Time) bool {
	t, _, ok := trustedTime(StatTimes(info))
	return ok && t.After(cutoff)
}
