package forensics

import (
	"guardian/collector/shared"
	"guardian/model"
)

// 日志事件上报条数上限。两个平台各有一份而不是统一成一个数：Windows 拉的是结构化
// 事件通道（4624/4625/4688 这些一台域内机器一天就能有几万条），Linux 拉的是文本日志
// 且各子采集自己还带小上限，量级本来就不同。这里只负责把「触顶了」这件事说出来，
// 不动各自的取值——改上限是另一回事，需要各自平台的实测数据支撑。
const (
	EventLogMaxWindows = 300
	EventLogMaxLinux   = 500
)

// applyEventLogCap 按上限截断日志事件清单，并在触顶时把截断声明插到最前面。
//
// 单独提成函数、上限用参数传，都是为了能测「没触顶」那个方向：条目数取决于跑测试的
// 那台机器，把判定条件改成 if true 注入一个必然误报，在一台日志足够多的机器上照样全绿。
// 而误报方向同样有害——凭空多出一条「有证据被丢弃」的声明，会让人去追一批并不存在的条目。
// 这条教训来自 applyTimelineCap，那边是实际验出来的。
//
// 调用方必须在这之后再追加那些「量小但不可替代」的证据（USB 接入历史、回收站记录、
// 日志未开启声明），否则它们会被爆破日志之类的高分噪声挤掉。见两侧 CollectEventLogs。
func ApplyEventLogCap(out []model.EventLogItem, max int) []model.EventLogItem {
	if len(out) <= max {
		return out
	}
	dropped := len(out) - max
	out = out[:max]
	shared.SourceFor(model.DimLogAudit, shared.PartSysLog).HitLimit(
		"日志事件上报汇总",
		len(out),
		"上报条数达到上限 "+shared.Itoa(max)+"，已丢弃 "+shared.Itoa(dropped)+" 条低风险条目",
	)
	// 声明必须在截断之后构造，否则它自己会被截掉，而那正是它要报告的那件事；
	// 放最前面是因为它是关于整份清单的元信息，不是一个真实事件，不该按风险分
	// 跟真实条目排在一起——一份 300 行的表格，最后一行没人会看到。
	return append([]model.EventLogItem{eventLogTruncNotice(dropped, len(out))}, out...)
}

// eventLogTruncNotice 在上报条数触顶时声明「这份清单是截断过的」。
//
// 不声明的话，撞上限与没撞上限在界面上完全一样。日志维度比文件时间线更容易撞：一台
// 正在被爆破的机器，光是认证失败与进程创建就能把配额吃满，而那恰恰是最需要往下看的时候。
//
// 最坏的读法有两个。一是把条数当完整度：「就这 300 条，看完了」。二是调大回溯天数之后
// 条数一模一样，于是得出「更早没有痕迹」——实际是更早的事件确实被算进来了，只是按风险
// 排序后挤掉了同样数量的低分条目，他据此排除掉的正是自己刚要求去查的那段时间。
//
// 还有一条是这个维度特有的，必须单独说：同分条目按时间倒序排，所以在上限边界上被丢掉的
// 是「同一风险档里较早的那些」。取证最关心的「第一次出现在什么时候」恰好落在被丢的那一头，
// 而幸存下来的最早那条看起来就像是首次——这是一个会主动误导人的形态，不是单纯的少了点数据。
func eventLogTruncNotice(dropped, kept int) model.EventLogItem {
	var r shared.RiskAccumulator
	// 给到 medium 档，不是因为它本身有多危险，而是控制台与 HTML 报告只列 high/medium
	// 的事件（见 report.go 的 HighEvents 与 printText）。0 分的声明在那两处根本不出现，
	// 而这条声明的全部价值就在于让人在读结论之前先知道结论是不完整的。
	r.Add(30, "日志事件上报条数触顶（上限 "+shared.Itoa(dropped+kept)+" 条中的 "+shared.Itoa(kept)+
		" 条），已丢弃 "+shared.Itoa(dropped)+" 条低风险条目")
	r.Add(0, "该结果为「未全部呈现」而非「仅此 "+shared.Itoa(kept)+" 条风险事件」，条目总数不能作为排查完整度的依据")
	r.Add(0, "被丢弃的是排序后分数最低的部分，高风险条目不会因此丢失；"+
		"但同分条目按时间倒序，被丢的是同一档里较早的那些——本清单中最早的一条不一定是真正的首次")
	r.Add(0, "调大 -days 后条目数不再增长即为触顶所致，不能读成「更早没有痕迹」；"+
		"用 -table eventlogs 导出后自行筛选，或缩小回溯天数分段查看")
	lvl, sc, rr := r.Result()
	return model.EventLogItem{
		// Time 留空：声明没有发生时刻，填一个「现在」会让它混进时间线被当成事件。
		Channel: "采集声明",
		// Category 与 Detail 都写成自解释的整句，因为 -table eventlogs 导出的 TSV 只有
		// time/channel/risk/category/detail 五列，不含 RiskReasons——上面那几条说明在
		// TSV 里全部丢失，而 TSV 恰恰是拿去 grep/awk 做批量筛查的那条路径。
		Category: "日志事件呈现受限",
		Detail: "(本条为采集声明，非事件) 日志事件上报条数触顶，已丢弃 " + shared.Itoa(dropped) +
			" 条低风险条目，本次只呈现风险最高的 " + shared.Itoa(kept) + " 条；条目总数不代表排查完整度",
		RiskLevel:   lvl,
		RiskScore:   sc,
		RiskReasons: rr,
	}
}
