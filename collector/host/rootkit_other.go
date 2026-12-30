//go:build !linux

package host

import (
	"guardian/collector/shared"
	"guardian/model"
)

// 这两项在本平台是空壳，而 rootkit 与隐藏进程在 Windows 上既真实存在又高发——
// 这是能力缺口，不是「本平台没这回事」，所以必须写进报告。不声明的话，覆盖清单上
// 「自启/持久化 已执行 138 条」会让人踏实地以为 rootkit 也过了一遍，而实际上这个
// 方向一行检测代码都没跑过。静默判负比报错危险得多：报错会让人再查一次，静默
// 只会让人合上报告。
func init() {
	shared.DeclareUnsupported(model.DimPersistence, PartHiddenProcs,
		"枚举隐藏进程需要内核视角（比对 PsActiveProcessHead、句柄表、ETW），用户态拿不到可靠结论；"+
			"这一面请用 PCHunter、火绒剑一类内核级工具单独排查")
	shared.DeclareUnsupported(model.DimPersistence, PartRootkit,
		"内核模块、隐藏端口、LD_PRELOAD 这三项判据都是 Linux 特有形态，Windows 上的对应面是恶意驱动与"+
			"SSDT/内核回调挂钩，同样需要内核态检测；本次结果里的驱动类自启项只覆盖已注册的服务，"+
			"藏起来的驱动不在其中")
}

// CollectHiddenProcs 隐藏进程检测（基于 /proc 枚举与 stat 比对）目前仅在 Linux 实现，
// 其它平台返回空。
func CollectHiddenProcs() []model.PersistenceItem {
	return nil
}

// CollectRootkitExtra Rootkit 增强检测（内核模块 / 隐藏端口 / LD_PRELOAD）仅 Linux 实现，
// 其它平台返回空。
func CollectRootkitExtra() []model.PersistenceItem {
	return nil
}

func CollectKernelModuleNames() []string { return nil }
