package collector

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

	// 下面这三个维度连同它们的片段，完整扫描（scan.go）与「近 N 天」快速路径
	// （rescan.go）会各 runPart 一遍。两处必须是同一份名字：敲错一个字不会编译失败，
	// 只会让快速路径的超时记录挂到一个覆盖清单不认识的维度上——那条记录于是没人
	// 消费，界面把「没查完」照旧显示成「已执行 N 条」，正好是超时声明要防的那件事。
	dimFileTimeline = DimFileTimeline
	dimLogAudit     = DimLogAudit
	dimWebLog       = DimWebLog

	partWebSrvLog   = "Web/中间件日志"
	partBrowserHist = "浏览器历史"
	partAccessLog   = "访问日志分析"
)
