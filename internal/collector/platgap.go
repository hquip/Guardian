package collector

import (
	"runtime"
	"strings"
)

// 片段级的平台缺口声明：让「本平台压根没有这项检查」成为一条读得到的事实。
//
// 起因是自证体系里的一个洞。覆盖清单（coverage.go）的声明粒度是「维度」，而一个维度
// 由十来个采集片段拼成：「自启/持久化」在 Windows 上跑 9 个片段、采到上百条，清单于是
// 显示「已执行 138 条」——读的人合理地以为 rootkit 也查过了。实际上 CollectHiddenProcs
// 与 CollectRootkitExtra 在 Windows 上是 return nil，一行检测代码都没跑过，而报告里没有
// 一个字提到这件事。
//
// 讽刺的是这个维度的说明自己写着「而不是让该维度悄悄空着」——它郑重声明了 Linux 侧
// 国产化模块的缺失，对 Windows 侧 rootkit 的缺失却只字未提。声明写给了一半的用户。
//
// 这是 Coverage / Runtime / Timeouts 之后的第四层：
//
//	Coverage 答「哪些维度没查」
//	Runtime  答「查的是哪台机器」
//	Timeouts 答「说好要查的，哪些没查完」
//	这里     答「这个维度里，本平台压根没有的检查项是哪些」
//
// 与超时的关键差别是可补救性。超时能用 -timeout 调大后重扫补齐，平台缺口不能——
// 对着一台 Windows 说「重扫一次就能查到 rootkit」，是把人支去做一件做不到的事，
// 比不说更浪费时间。两者的措辞必须分开。

// 需要跨文件对齐的维度名与片段名。
//
// 提成常量而不是各写各的字面量：声明在 *_other.go 里、使用在 scan.go 里、维度名还要
// 与 coverageDims 对上，三处任何一处敲错一个字，缺口声明就会挂到一个不存在的片段上，
// 而这种错编译器不会报，测试也未必发现——报告照样渲染，只是说了句没意义的话。
const (
	dimPersist = DimPersistence

	partHiddenProcs = "隐藏进程"
	partRootkit     = "Rootkit 检查"
	partSilverFox   = "银狐专项痕迹"
	partADTriage    = "域控专项排查"

	// 下面这三个维度连同它们的片段，完整扫描（scan.go）与「近 N 天」快速路径
	// （rescan.go）会各 runPart 一遍。两处必须是同一份名字：敲错一个字不会编译失败，
	// 只会让快速路径的超时记录挂到一个覆盖清单不认识的维度上——那条记录于是没人
	// 消费，界面把「没查完」照旧显示成「已执行 N 条」，正好是超时声明要防的那件事。
	dimFileTimeline = DimFileTimeline
	dimLogAudit     = DimLogAudit
	dimWebLog       = DimWebLog

	partFileWalk    = "文件遍历"
	partSysLog      = "系统日志"
	partWebSrvLog   = "Web/中间件日志"
	partBrowserHist = "浏览器历史"
	partAccessLog   = "访问日志分析"
)

// UnsupportedPart 一个在当前平台没有实现的采集片段。
//
// 进 JSON 与 TimedOutPart 同理：一份结果必须能自己说明哪里是空的、为什么空。
// 离线归档半年后再打开这份报告的人，没有别的办法知道当时那台机器上少查了什么。
type UnsupportedPart struct {
	Dimension string `json:"dimension"` // 归属维度，必须与 coverageDims 的 name 对齐
	Part      string `json:"part"`      // 采集片段名，与 scan.go 里 runPart 的 part 一致
	Reason    string `json:"reason"`    // 为什么没有，以及这块证据该从哪里找
}

// unsupportedParts 由各 *_other.go 的 init() 注册。
//
// 让声明与「返回 nil 的那个实现」待在同一个文件里，是这套机制唯一的防漂移手段。
// 把静态表放在别处的话，哪天有人补上了 Windows 版 rootkit 检测，表不会跟着改，报告
// 会继续声明一件已经不成立的事——而这个方向的错误更糟：它让人放弃去看一份真实存在
// 的结果。放在一起，删掉 return nil 的人手指头就压在那句声明上。
//
// 只在 init() 期间写入，之后全程只读，因此不加锁：Go 保证 init 跑完才进 main。
var unsupportedParts []UnsupportedPart

// declareUnsupported 声明本平台没有某个采集片段。
func declareUnsupported(dim, part, reason string) {
	unsupportedParts = append(unsupportedParts, UnsupportedPart{Dimension: dim, Part: part, Reason: reason})
}

// unsupportedList 返回本平台的缺口声明副本（无缺口时为 nil）。
func unsupportedList() []UnsupportedPart {
	if len(unsupportedParts) == 0 {
		return nil
	}
	out := make([]UnsupportedPart, len(unsupportedParts))
	copy(out, unsupportedParts)
	return out
}

// unsupportedByDim 按维度归拢缺口，供覆盖清单使用。
func unsupportedByDim(parts []UnsupportedPart) map[string][]UnsupportedPart {
	if len(parts) == 0 {
		return nil
	}
	m := make(map[string][]UnsupportedPart, len(parts))
	for _, p := range parts {
		m[p.Dimension] = append(m[p.Dimension], p)
	}
	return m
}

// mergeGapNote 把平台缺口说明并进该维度原有的说明里。
//
// 措辞刻意避开「重扫」「调大参数」这类补救话术：这里说的是本平台没有这项能力，
// 给出的必须是别的路子（换工具、换取证手段），而不是让人把同一件事再做一遍。
func mergeGapNote(base string, gaps []UnsupportedPart) string {
	if len(gaps) == 0 {
		return base
	}
	names := make([]string, 0, len(gaps))
	for _, g := range gaps {
		names = append(names, g.Part)
	}
	n := "本平台没有以下检查项，该维度的结果里不含它们对应的证据：" + strings.Join(names, "、") +
		"。这是能力边界，不是本次没查到——重扫或调大 -timeout 都不会让它们出现"
	for _, g := range gaps {
		if g.Reason != "" {
			n += "；" + g.Part + "：" + g.Reason
		}
	}
	if base == "" {
		return n
	}
	// 缺口在前、原有说明在后：读的人先要知道这个维度缺了哪一块，再看它平时管什么。
	// 措辞刻意避开 mergeTimeoutNote 的「常规覆盖说明」，两段都出现时才分得清层次。
	return n + "。本维度其余部分的覆盖范围：" + base
}

// unsupportedOnThisPlatform 一句准确的「这项能力在当前平台没有」，供 *_other.go 的
// 空实现把话说清楚。
//
// 存在的理由是一次真实的错话。forensics_other.go 里三个面向用户的字符串写的是
// 「证据采集仅支持 Linux 目标」「进程内存 dump 仅支持 Linux 目标」「进程画像仅支持
// Linux 目标」——而这三项在 Windows 上全都有实现（forensics_windows.go）。那个文件的
// 构建标签是 !linux && !windows，所以这几句话只会在 macOS/BSD 上出现，而它们恰恰对着
// 一个 Windows 用户永远看不到的屏幕，宣布 Windows 也没有这个功能。看到的人会据此放弃
// 一条本来走得通的路：换台 Windows 机器跑就是了。
//
// 措辞上避开「仅支持 X」这种以偏概全的句式，改成「当前平台没有 + 哪些平台有」：
// 前者在多一个平台实现之后就变成假话，而没有任何东西会提醒你去改它。
//
// what 用「」括起来，不是为了好看。调用方传进来的名字有中文也有中英混排（「进程内存
// dump」就是一个），直接拼的话后者会得到「进程内存 dump在当前平台」——拉丁字母后面
// 紧跟中文，没有空格。补一个空格又会让纯中文的那两条多出一处「证据采集 在当前平台」。
// 括号一并解决了两种情形，顺带让能力名在一长串说明里能一眼找到。
func unsupportedOnThisPlatform(what string) string {
	return "「" + what + "」在当前平台（" + runtime.GOOS + "）没有实现；本工具的「" + what +
		"」在 Linux 与 Windows 上均可用，需要时请在对应平台上运行"
}
