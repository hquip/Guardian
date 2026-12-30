//go:build !linux && !windows

package collector

import "errors"

// 这批服务端取证功能在 Linux 与 Windows 上都有实现，本文件是**第三平台**（macOS、
// 各 BSD 等）的空实现——构建标签 !linux && !windows 就是这个意思。
//
// 这段话原本说的是相反的意思：它把这七项描述成 Linux 专有，而它们当时已经全部有了
// Windows 实现（forensics_windows.go、conffiles_windows.go、weblog_extra_windows.go）。
// 一句和实现相反的注释比没有注释更贵：下一个人据此认定 Windows 侧是空的，于是去重写
// 一遍已经存在的东西，或者反过来在这里补一个「那边也不支持」的分支，把通的路堵上。
//
// 更要紧的是后三个函数——同样的错话被写进了返回给用户的错误串与提示文案，那是屏幕上
// 真会出现的字。一个 macOS 用户照着它去理解，就不会再想到换台 Windows 机器跑，而那条
// 路本来是通的。措辞现在统一走 unsupportedOnThisPlatform，把「当前平台没有」和「哪些
// 平台有」分开说。
//
// 出错时的七句原文逐字保留在 platclaim_test.go 的
// TestPlatClaimDetectorCatchesTheOriginalBug 里当回归样本。放在那边而不是抄在这里，
// 是因为同一个测试会扫描本文件的正文核对平台说法——把错话引在这儿，等于自己触发自己。

// CollectForensicsPersist 在本平台无实现，返回空。
//
// 返回 nil 而不是报错，是因为它在扫描主流程里被调用：这个维度少一批条目，覆盖清单
// （coverage.go）会照实反映，不需要在这里中断整次扫描。下面三个同理。
func CollectForensicsPersist(days int) forensicsPersistSnapshot { return forensicsPersistSnapshot{} }

// RefreshForensicsPersist 在本平台无实现，原样返回。
func RefreshForensicsPersist(base []PersistenceItem, days int) []PersistenceItem { return base }

// CollectConfigTimeline 在本平台无实现，返回空。
func CollectConfigTimeline(days int) []FileTimelineItem { return nil }

// CollectWebServerLogs 在本平台无实现，返回空。
func CollectWebServerLogs(days int) []EventLogItem { return nil }

// CollectEvidence 在本平台无实现。Linux 与 Windows 上均可用。
func CollectEvidence(outPath string) (string, error) {
	return "", errors.New(unsupportedOnThisPlatform("证据采集"))
}

// DumpProcessMem 在本平台无实现。Linux 与 Windows 上均可用。
func DumpProcessMem(pid int, outPath string) (string, error) {
	return "", errors.New(unsupportedOnThisPlatform("进程内存 dump"))
}

// ProcessGraph 在本平台无实现。Linux 与 Windows 上均可用。
func ProcessGraph(pid int) string { return unsupportedOnThisPlatform("进程画像") }
