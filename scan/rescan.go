package scan

import (
	"guardian/collector/cloud"
	"guardian/collector/email"
	"guardian/collector/forensics"
	"guardian/collector/host"
	"guardian/collector/mail"
	"guardian/collector/middleware"
	"guardian/collector/perimeter"
	"guardian/collector/shared"
	"guardian/model"
)

// 「近 N 天」快速路径：只重采按天数过滤的那几个维度，其余沿用上一次完整扫描的结果。
//
// 放在 collector 而不是留在 Web 层，是因为它需要的东西全在这个包里且都不导出：runPart
// 的片段级超时、shared.ResetAbort 的中断状态、buildCoverage 的覆盖清单。让调用方自己拼一遍的
// 代价不是编译错误，而是这几样悄悄少掉——原来的实现就是那样：三个裸调用，没有超时保护，
// 不重置中断状态，覆盖清单还停在上一次完整扫描的条数上。
//
// 差别不是理论上的。这条路径由界面上那个天数滑块触发，用户的心理预期是「换个时间窗
// 再看一眼」，代价感极低，于是会反复点。而它背后跑的是全盘文件遍历和整个 /var/log 的
// 解析——本工具里最慢、最容易被断连的网络挂载点卡死的两项。完整扫描卡住了至少还有
// 「停止扫描」和三分钟的片段超时兜底，这里两样都没有：一次点击就能把 Web 端永久挂住，
// 而页面上只显示「正在扫描」。

// TimelineRescan 一次快速路径采集到的结果。
//
// 单独一个类型而不是四个返回值，是为了让 Web 层能在中间插一脚做 IOC/白名单标注——
// 那两样在 ioc 包里，而 ioc 依赖本包，本包不能反过来调它。
type TimelineRescan struct {
	FileTimeline []model.FileTimelineItem
	EventLogs    []model.EventLogItem
	WebLogs      []model.WebLogItem
	// Timeouts 本次重采中被放弃等待的片段，交给 ApplyTimelineRescan 并进结果。
	Timeouts []model.TimedOutPart
	// Sources 本次重采各采集源的读取状态，交给 ApplyTimelineRescan 按维度替换旧记录。
	Sources []model.SourceStatus
}

// rescanDims 快速路径会整份替换掉的维度。
//
// 这份清单同时是超时记录的清理范围，必须与下面 RescanTimelineDims 实际重采的维度
// 严格一致：少一个，那个维度上一次的超时记录会永远挂着；多一个，别的维度的超时记录
// 会被无故抹掉。TestRescanDimsMatchCoverage 把它与覆盖清单钉在一起。
var rescanDims = []string{model.DimFileTimeline, model.DimLogAudit, model.DimWebLog}

// rescanFuncs 快速路径实际调用的那几个采集函数。
type rescanFuncs struct {
	fileTimeline   func(days int) []model.FileTimelineItem
	eventLogs      func(days int) []model.EventLogItem
	discoveredLogs func(days int, dirs []string) []model.EventLogItem
	webSrvLogs     func(days int) []model.EventLogItem
	browserHist    func() []model.EventLogItem
	webAccessLog   func(days int) []model.WebLogItem
	mailLogs       func(days int) []model.EventLogItem
	dnsTunnel      func(days int) []model.EventLogItem
}

// rescanSrc 采集函数表，测试可替换。
//
// 做成可替换的变量而不是把调用直接写死，理由与 usbApplyJournalResult 被抽成纯函数是
// 同一个：RescanTimelineDims 除了接线什么也不干，而接线恰恰是测试最够不着的地方——
// 真跑一遍要全盘遍历加解析整个 /var/log，进不了单元测试；不跑的话，「少接了一个片段」
// 「runPart 被拆掉了」「shared.ResetAbort 没了」这三种改动就没有任何东西能拦住，而它们都不会
// 让别的测试变红，也都不是能靠读代码看出来的那种错。
var rescanSrc = rescanFuncs{
	fileTimeline: func(days int) []model.FileTimelineItem {
		return forensics.CollectFileTimeline(days, forensics.CollectConfigTimeline)
	},
	eventLogs:      forensics.CollectEventLogs,
	discoveredLogs: forensics.CollectDiscoveredLogs,
	webSrvLogs:     middleware.CollectWebServerLogs,
	browserHist:    forensics.CollectBrowserHistory,
	webAccessLog:   middleware.CollectWebAccessLog,
	mailLogs:       mail.CollectMailLogs,
	dnsTunnel:      host.CollectDNSTunnelLogs,
}

// RescanTimelineDims 重采「文件时间线」「日志审计」「Web 访问日志」三个按天数过滤的维度。
//
// 采的是这三个维度的全部片段，不只是各自的主采集。这一条是有代价才写下的：原来的快速
// 路径只调 CollectEventLogs，于是每点一次天数滑块，日志审计维度里的 Web/中间件日志
// （nginx error.log、Tomcat 的攻击痕迹）、浏览器下载记录、以及全部关联研判结论就整批
// 消失——它们本来就在这个维度里，只是由另外几个片段采的。用户看到的现象是「把天数
// 调大反而少了几十条」，最自然的解读恰恰是最错的那个：那段时间没事。
func RescanTimelineDims(opt ScanOptions) TimelineRescan {
	tr := newTimeoutTracker(opt.partTimeout())
	st := model.NewSourceTracker()
	defer shared.BindSourceTracker(st)()
	// 与 ScanAllWith 开头同一句，理由也一样：中断通道一旦 close 就一直是 close 状态。
	// 不重置的话，用户中断过一次之后，后面每一次拖动天数滑块都会立刻「全部片段因中断
	// 未执行」，并产出一份格式完好、三个维度全空的结果覆盖掉原来那份好的。
	shared.ResetAbort()
	days := opt.TimelineDays

	src := rescanSrc

	var ft []model.FileTimelineItem
	if !opt.SkipFileTimeline {
		setProgress("扫描文件时间线…")
		ft = runPart(tr, model.DimFileTimeline, shared.PartFileWalk, slowPartMult,
			func() []model.FileTimelineItem { return src.fileTimeline(days) })
	}

	var el []model.EventLogItem
	if !opt.SkipEventLogs {
		setProgress("采集日志审计…")
		el = runPart(tr, model.DimLogAudit, shared.PartSysLog, slowPartMult,
			func() []model.EventLogItem { return collectEventRules(opt, src.eventLogs) })
		el = append(el, runLogDiscovery(tr, opt, days, src.discoveredLogs)...)
		el = append(el, runPart(tr, model.DimLogAudit, middleware.PartServerLog, slowPartMult,
			func() []model.EventLogItem { return src.webSrvLogs(days) })...)
		el = append(el, runPart(tr, model.DimLogAudit, mail.PartLog, slowPartMult,
			func() []model.EventLogItem { return src.mailLogs(days) })...)
		el = append(el, runPart(tr, model.DimLogAudit, host.PartDNSTunnel, 1,
			func() []model.EventLogItem { return src.dnsTunnel(days) })...)
		el = append(el, runPart(tr, model.DimLogAudit, partBrowserHist, 1, src.browserHist)...)
		if opt.CloudAuditPath != "" {
			el = append(el, runPart(tr, model.DimLogAudit, cloud.PartAudit, 1,
				func() []model.EventLogItem { return cloud.CollectAudit(opt.CloudAuditPath, days) })...)
		}
		if opt.PerimeterLogPath != "" {
			el = append(el, runPart(tr, model.DimLogAudit, perimeter.PartPerimeter, 1,
				func() []model.EventLogItem { return perimeter.CollectPerimeter(opt.PerimeterLogPath, days) })...)
		}
		if opt.CloudOfficeAuditPath != "" {
			el = append(el, runPart(tr, model.DimLogAudit, cloud.PartOfficeAudit, 1,
				func() []model.EventLogItem { return cloud.CollectOfficeAudit(opt.CloudOfficeAuditPath, days) })...)
		}
		if opt.CloudLive {
			el = append(el, runPart(tr, model.DimLogAudit, cloud.PartLive, 1,
				func() []model.EventLogItem { return collectCloudLive(opt) })...)
		}
		if opt.EmailPhishPath != "" {
			el = append(el, runPart(tr, model.DimLogAudit, email.PartPhishing, 1,
				func() []model.EventLogItem { return email.CollectPhishing(opt.EmailPhishPath, days) })...)
		}
		el = append(el, collectVMwareLogs(tr, opt)...)
	}

	var wl []model.WebLogItem
	if !opt.SkipWebLog {
		setProgress("分析 Web 访问日志…")
		collected := runPart(tr, model.DimWebLog, middleware.PartAccessLog, slowPartMult,
			func() webRulesResult { return collectWebRules(opt, src.webAccessLog) })
		wl, el = collected.logs, append(el, collected.findings...)
	}
	recordSigmaOmissions(opt)

	setProgress("汇总研判…")
	// 家族与银狐标注只加在刚采到的这三份上。整份结果重标一遍是不行的：其余维度沿用的是
	// 上一次已经标注过的数据，再标一次会把同一条理由重新插到最前面、分数再加 90——
	// 用户每拖一次滑块，同一个进程就往上涨一档，几下之后满屏高危，而机器上什么都没变。
	part := model.ScanResult{FileTimeline: ft, EventLogs: el, WebLogs: wl}
	host.AnnotateSilverFox(&part)
	AnnotateFamilies(&part)

	return TimelineRescan{
		FileTimeline: part.FileTimeline,
		EventLogs:    part.EventLogs,
		WebLogs:      part.WebLogs,
		Timeouts:     tr.list(),
		Sources:      st.List(),
	}
}

// ApplyTimelineRescan 把一次快速路径的结果并进上一次完整扫描的结果，并重建所有派生字段。
//
// opt 须与产出 res 的那次完整扫描用的是同一个，否则重建出来的覆盖清单会把当时 -skip
// 掉的维度改写成「已执行 0 条」——那正好是把「没查」说成「没事」。
func ApplyTimelineRescan(res *model.ScanResult, r TimelineRescan, opt ScanOptions) {
	if res == nil {
		return
	}
	res.FileTimeline = r.FileTimeline
	res.EventLogs = r.EventLogs
	res.WebLogs = r.WebLogs
	res.Timeouts = mergeRescanTimeouts(res.Timeouts, r.Timeouts, rescanDims)
	res.Sources = mergeRescanSources(res.Sources, r.Sources, rescanDims)

	// 关联研判必须在三份数据都换好之后重跑：它的输入是整份结果，而它上一次的结论就挂在
	// EventLogs 里，刚刚被整份替换掉了。不重跑就是净丢失——丢的还是这个工具里结论性
	// 最强的那几条（「疑似爆破成功入侵」这一类），而它们恰恰不会以「少了几条日志」的
	// 形态被察觉，只是研判区变空了。
	res.EventLogs = append(res.EventLogs, CollectCorrelations(res)...)
	res.Timeline = BuildTimeline(res)
	// 覆盖清单要重建：它记的是各维度的条目数与执行状态，而这两样刚刚都变了。不重建的话
	// 条数停在上一次完整扫描上，超时状态也是——一次卡住的重采会显示成上一次那个「已执行」。
	res.Coverage = buildCoverage(opt, res)
	res.IntrusionPath = BuildIntrusionPath(res)
	res.Summary = summarize(*res)
	setProgress("")
}

// mergeRescanTimeouts 用新一轮的超时记录替换掉被重采维度的旧记录，其余维度原样保留。
//
// 两个方向都会出错，所以不能简单地二选一：
//
//   - 整份替换：进程、网络这些没有重采的维度，它们的超时记录会跟着消失。可数据还是
//     上次那份不完整的数据——覆盖清单于是把「没查完」显示成「已执行 N 条」，而那个 N
//     恰好是卡住之前采到的那点，看起来和一次正常的成功没有任何区别。
//   - 原样追加：上一次文件时间线超时、这一次跑通了，旧记录还挂着，维度就永远停在
//     「超时中止」。这是用户重扫一次本已解决的问题，界面却告诉他没解决，于是他去排查
//     一个不存在的挂载点故障。
func mergeRescanTimeouts(old, fresh []model.TimedOutPart, dims []string) []model.TimedOutPart {
	drop := make(map[string]bool, len(dims))
	for _, d := range dims {
		drop[d] = true
	}
	out := make([]model.TimedOutPart, 0, len(old)+len(fresh))
	for _, p := range old {
		if !drop[p.Dimension] {
			out = append(out, p)
		}
	}
	out = append(out, fresh...)
	if len(out) == 0 {
		return nil
	}
	return out
}
