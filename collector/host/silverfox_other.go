//go:build !windows

package host

import (
	"guardian/collector/shared"
	"guardian/model"
)

// 银狐是 Windows 木马，本平台没有注册表可查——单看「目标是否存在」，这一条本可以不声明。
// 声明它是因为另一件事：银狐专项是这个工具对外最响的一块招牌，读报告的人会默认它查过了。
// 把「主动检查没跑、跨维度比对照跑」讲清楚，比让人自己去猜银狐那一栏的空白代表什么要好，
// 而这两种解读的差别是「本机干净」和「本机没查」。
func init() {
	shared.DeclareUnsupported(model.DimPersistence, PartSilverFox,
		"银狐(ValleyRAT/Winos)的落地形态是 Windows 注册表键与特定路径文件，本平台不存在这些位置；"+
			"跨维度特征比对（AnnotateSilverFox）仍照常执行，若本机是它的 C2 或跳板，"+
			"仍可能在网络连接与进程维度被标出")
}

// CollectSilverFoxArtifacts 银狐(ValleyRAT/Winos)为 Windows 木马，注册表/落地文件主动检查
// 仅在 Windows 上实现；其它平台返回空（跨维度特征比对仍由 AnnotateSilverFox 执行）。
func CollectSilverFoxArtifacts() []model.PersistenceItem {
	return nil
}
