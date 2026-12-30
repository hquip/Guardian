package shared

import (
	"bytes"
	"runtime"

	"github.com/shirou/gopsutil/v3/host"

	"guardian/model"
)

// DeclareUnsupported 声明本平台没有某个采集片段。
func DeclareUnsupported(dim, part, reason string) {
	unsupportedParts = append(unsupportedParts, model.UnsupportedPart{Dimension: dim, Part: part, Reason: reason})
}

// UnsupportedParts 返回本平台的缺口声明副本（无缺口时为 nil）。
func UnsupportedParts() []model.UnsupportedPart {
	if len(unsupportedParts) == 0 {
		return nil
	}
	out := make([]model.UnsupportedPart, len(unsupportedParts))
	copy(out, unsupportedParts)
	return out
}

// unsupportedParts 由各 *_other.go 的 init() 注册。
//
// 让声明与「返回 nil 的那个实现」待在同一个文件里，是这套机制唯一的防漂移手段。
// 把静态表放在别处的话，哪天有人补上了 Windows 版 rootkit 检测，表不会跟着改，报告
// 会继续声明一件已经不成立的事——而这个方向的错误更糟：它让人放弃去看一份真实存在
// 的结果。放在一起，删掉 return nil 的人手指头就压在那句声明上。
//
// 只在 init() 期间写入，之后全程只读，因此不加锁：Go 保证 init 跑完才进 main。
var unsupportedParts []model.UnsupportedPart

// UnsupportedOnThisPlatform 一句准确的「这项能力在当前平台没有」，供 *_other.go 的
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
func UnsupportedOnThisPlatform(what string) string {
	return "「" + what + "」在当前平台（" + runtime.GOOS + "）没有实现；本工具的「" + what +
		"」在 Linux 与 Windows 上均可用，需要时请在对应平台上运行"
}

// CollectHost 采集被排查主机的基础信息。
func CollectHost() model.HostInfo {
	info, err := host.Info()
	if err != nil || info == nil {
		return model.HostInfo{}
	}
	return model.HostInfo{
		Hostname:    info.Hostname,
		OS:          info.OS,
		Platform:    info.Platform,
		PlatformVer: info.PlatformVersion,
		KernelArch:  info.KernelArch,
		BootTime:    int64(info.BootTime),
	}
}

// JSONArrayBytes 把 PowerShell ConvertTo-Json 对单元素返回的对象 {} 兜底包成数组 []。
func JSONArrayBytes(data []byte) []byte {
	t := bytes.TrimSpace(data)
	if len(t) > 0 && t[0] == '{' {
		out := make([]byte, 0, len(t)+2)
		out = append(out, '[')
		out = append(out, t...)
		out = append(out, ']')
		return out
	}
	return t
}

const (
	PartFileWalk = "文件遍历"
	PartSysLog   = "系统日志"
)
