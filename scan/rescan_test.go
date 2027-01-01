package scan

import (
	"strings"
	"sync"
	"testing"
	"time"

	"guardian/collector/host"
	"guardian/collector/mail"
	"guardian/collector/middleware"
	"guardian/collector/shared"
	"guardian/model"
)

func TestRescanTimelineDimsDoesNotRunSkippedCollectors(t *testing.T) {
	called, _ := rescanStubs(t, 0)
	got := RescanTimelineDims(ScanOptions{SkipFileTimeline: true, SkipEventLogs: true, SkipWebLog: true})
	if len(*called) != 0 {
		t.Errorf("ran skipped collectors: %v", *called)
	}
	if len(got.FileTimeline)+len(got.EventLogs)+len(got.WebLogs)+len(got.Timeouts) != 0 {
		t.Errorf("skipped collectors returned results: %+v", got)
	}
}

// TestRescanDimsAreKnownToCoverage 快速路径清理的维度名必须是覆盖清单认识的。
//
// 这三个名字现在同时出现在三处：rescanDims、rescan.go 里的 runPart、coverageDims。
// 敲错任何一处都不会编译失败，后果是超时记录挂到一个没人查的维度上——覆盖清单照旧
// 显示「已执行 N 条」，而 N 是卡住之前采到的那点，看起来和一次正常的成功毫无区别。
// 超时声明整套机制存在的理由就是把这两种情况分开，挂错名字等于机制没接上。
func TestRescanDimsAreKnownToCoverage(t *testing.T) {
	cov := buildCoverageFor("linux", ScanOptions{}, &model.ScanResult{})
	for _, d := range rescanDims {
		if _, ok := findCoverage(cov, d); !ok {
			t.Errorf("rescanDims 里的 %q 不在 coverageDims 中：这个维度的超时记录不会被任何人消费", d)
		}
	}
	if len(rescanDims) == 0 {
		t.Fatal("rescanDims 为空：快速路径的超时记录将永远清不掉，维度会一直停在「超时中止」")
	}
}

// TestRescanTimeoutShowsAsTimedOutDim 快速路径记下的超时要能在覆盖清单里显示成「超时中止」。
//
// 上一条测的是名字对得上，这一条测的是对上之后确实产生了后果：把 runPart 会写出的那种
// 记录原样喂给 buildCoverageFor，三个维度都得从「已执行」翻成「超时中止」。少了这一条，
// 常量改名时上一条测试会跟着一起改、一起绿，而真正的行为已经没了。
func TestRescanTimeoutShowsAsTimedOutDim(t *testing.T) {
	cases := []struct{ dim, part string }{
		{model.DimFileTimeline, shared.PartFileWalk},
		{model.DimLogAudit, shared.PartSysLog},
		{model.DimLogAudit, middleware.PartServerLog},
		{model.DimLogAudit, mail.PartLog},
		{model.DimLogAudit, partBrowserHist},
		{model.DimWebLog, middleware.PartAccessLog},
	}
	for _, c := range cases {
		res := &model.ScanResult{Timeouts: []model.TimedOutPart{{Dimension: c.dim, Part: c.part, LimitMs: 540000}}}
		got := ""
		note := ""
		for _, it := range buildCoverageFor("linux", ScanOptions{}, res) {
			if it.Dimension == c.dim {
				got, note = it.Status, it.Note
			}
		}
		if got != model.CoverageTimeout {
			t.Errorf("%s/%s 超时后维度状态 = %q，应为 %q", c.dim, c.part, got, model.CoverageTimeout)
		}
		if !strings.Contains(note, c.part) {
			t.Errorf("%s 的说明里没提到卡住的是 %q：读的人不知道缺的是哪一块\n%s", c.dim, c.part, note)
		}
	}
}

// TestMergeRescanTimeoutsKeepsUnrescannedDims 没有重采的维度，它的超时记录必须留着。
//
// 整份替换是最顺手的写法，也正是错的那个：进程维度上次卡住了，这次快速路径没碰它，
// 数据还是那份不完整的数据——记录一丢，覆盖清单就把「没查完」显示成「已执行 N 条」。
func TestMergeRescanTimeoutsKeepsUnrescannedDims(t *testing.T) {
	// 三个被重采的维度上一次全都超时过，这样 rescanDims 少列任何一个都会留下一条旧记录。
	// 只放一两个的话，漏列的那个在这份数据里根本没有对应记录，改坏了也照样绿。
	old := []model.TimedOutPart{
		{Dimension: "进程", Part: "进程列表", LimitMs: 180000},
		{Dimension: model.DimFileTimeline, Part: shared.PartFileWalk, LimitMs: 540000},
		{Dimension: model.DimLogAudit, Part: shared.PartSysLog, LimitMs: 540000},
		{Dimension: model.DimWebLog, Part: middleware.PartAccessLog, LimitMs: 540000},
	}
	fresh := []model.TimedOutPart{{Dimension: model.DimLogAudit, Part: partBrowserHist, LimitMs: 180000}}

	got := mergeRescanTimeouts(old, fresh, rescanDims)
	count := map[string]int{}
	for _, p := range got {
		count[p.Dimension]++
	}
	if count["进程"] != 1 {
		t.Error("没有重采的「进程」维度超时记录被一起抹掉了：那份数据仍是不完整的，覆盖清单会谎报「已执行」")
	}
	for _, d := range []string{model.DimFileTimeline, model.DimWebLog} {
		if count[d] != 0 {
			t.Errorf("重采过的 %q 仍挂着上一次的超时记录：这次明明跑通了，界面却说没跑完", d)
		}
	}
	// 日志审计要恰好一条，且必须是本轮那条。多一条说明旧记录没清掉——那个维度会永远
	// 停在「超时中止」，用户重扫一次本已解决的问题，界面却告诉他没解决。
	if count[model.DimLogAudit] != 1 {
		t.Errorf("%q 的超时记录 = %d 条，应恰好 1 条（本轮新产生的那条）：%+v",
			model.DimLogAudit, count[model.DimLogAudit], got)
	}
	for _, p := range got {
		if p.Dimension == model.DimLogAudit && p.Part != partBrowserHist {
			t.Errorf("留下的是上一轮的旧记录 %q 而不是本轮的 %q", p.Part, partBrowserHist)
		}
	}
	if len(got) != 2 {
		t.Errorf("合并后 = %d 条，应为 2 条（进程 + 日志审计）：%+v", len(got), got)
	}
}

// TestMergeRescanTimeoutsClearsStaleWhenNothingTimedOut 重采全部跑通时，旧记录要清干净。
//
// 这是误报方向，和上面那条同等重要：用户重扫一次本已解决的问题，界面却一直挂着
// 「超时中止」，他会去排查一个不存在的挂载点故障。
func TestMergeRescanTimeoutsClearsStaleWhenNothingTimedOut(t *testing.T) {
	old := []model.TimedOutPart{
		{Dimension: model.DimFileTimeline, Part: shared.PartFileWalk, LimitMs: 540000},
		{Dimension: model.DimWebLog, Part: middleware.PartAccessLog, LimitMs: 540000},
	}
	if got := mergeRescanTimeouts(old, nil, rescanDims); len(got) != 0 {
		t.Errorf("重采全部跑通后仍留着 %d 条旧超时记录：%+v", len(got), got)
	}
	// 没有任何超时时给 nil 而不是空切片，与 tr.list() 一致——JSON 里这个字段该整个消失，
	// 而不是出现一个空数组让人以为「超时清单是空的，所以查过了」。
	if got := mergeRescanTimeouts(nil, nil, rescanDims); got != nil {
		t.Errorf("无超时时应返回 nil，实际 %#v", got)
	}
}

// rescanTestBase 造一份「上一次完整扫描」的结果：三个会被重采的维度里各有内容，
// 其余维度有一条已经标注过的高危进程。
func rescanTestBase() model.ScanResult {
	proc := model.ProcessInfo{PID: 4321, Name: "windowsevent.exe", Exe: `C:\ProgramData\windowsevent.exe`}
	res := model.ScanResult{
		Host:      model.HostInfo{Hostname: "srv-01"},
		ScanTime:  "2026-08-01 10:00:00",
		Processes: []model.ProcessInfo{proc},
		// ModUnix 必须给：BuildTimeline 只收 ModUnix > 0 的条目，留 0 的话这批数据
		// 压根进不了时间线，「时间线有没有重建」也就无从判断了。
		FileTimeline: []model.FileTimelineItem{
			{Path: "/tmp/old", Name: "old", ModTime: "2026-07-01 00:00:00", ModUnix: 1782518400},
		},
		EventLogs: []model.EventLogItem{{Channel: "auth.log", Category: "旧事件", Detail: "old"}},
		WebLogs:   []model.WebLogItem{{Source: "access.log", ClientIP: "10.0.0.1", SamplePath: "/old"}},
	}
	// 与真实扫描一样，先标注再统计——否则基线本身就不具备「已标注」这个性质，
	// 下面那条「不许重复标注」的断言会变成永远为真。
	host.AnnotateSilverFox(&res)
	AnnotateFamilies(&res)
	res.Timeline = BuildTimeline(&res)
	res.Coverage = buildCoverageFor("linux", ScanOptions{}, &res)
	res.Summary = summarize(res)
	return res
}

// TestApplyTimelineRescanRebuildsDerivedFields 派生字段必须跟着重采一起重建。
//
// 条目数、统计概览、覆盖清单、攻击时间线四样都是从这三个维度算出来的。漏掉任何一样，
// 界面显示的就是上一次的数字配这一次的明细——而最容易被当真的恰恰是覆盖清单里那个
// 条数，它是使用者判断「这次查全了没有」的唯一依据。
func TestApplyTimelineRescanRebuildsDerivedFields(t *testing.T) {
	res := rescanTestBase()
	oldEventCount := res.Summary.EventLogCount

	fresh := TimelineRescan{
		FileTimeline: []model.FileTimelineItem{
			{Path: "/tmp/a", Name: "a", ModTime: "2026-08-20 01:00:00", ModUnix: 1787270400},
			{Path: "/tmp/b", Name: "b", ModTime: "2026-08-20 02:00:00", ModUnix: 1787274000},
		},
		EventLogs: []model.EventLogItem{
			{Channel: "auth.log", Category: "新事件1", Detail: "n1"},
			{Channel: "auth.log", Category: "新事件2", Detail: "n2"},
			{Channel: "auth.log", Category: "新事件3", Detail: "n3"},
		},
		WebLogs: []model.WebLogItem{{Source: "access.log", ClientIP: "10.0.0.2", SamplePath: "/new"}},
	}
	ApplyTimelineRescan(&res, fresh, ScanOptions{TimelineDays: 30})

	if len(res.EventLogs) != 3 {
		t.Fatalf("日志事件没被换成新采的那份：%d 条", len(res.EventLogs))
	}
	if res.Summary.EventLogCount != 3 {
		t.Errorf("统计概览没重算：EventLogCount = %d（重采前 %d，实际 %d 条）",
			res.Summary.EventLogCount, oldEventCount, len(res.EventLogs))
	}
	if res.Summary.FileTimelineCount != 2 {
		t.Errorf("统计概览的文件时间线条数没重算：%d", res.Summary.FileTimelineCount)
	}
	for _, it := range res.Coverage {
		switch it.Dimension {
		case model.DimLogAudit:
			if it.Count != 3 {
				t.Errorf("覆盖清单的「日志审计」条数没重建：显示 %d，实际 %d", it.Count, len(res.EventLogs))
			}
		case model.DimFileTimeline:
			if it.Count != 2 {
				t.Errorf("覆盖清单的「文件时间线」条数没重建：显示 %d，实际 %d", it.Count, len(res.FileTimeline))
			}
		}
	}
	// 只断言「时间线非空」是不够的：上一次那份也是非空的，不重建照样能过。要看的是
	// 里面装的到底是哪一批数据——旧条目已经不在结果里了，还留在时间轴上就是凭空的证据。
	var hasNew, hasStale bool
	for _, e := range res.Timeline {
		switch e.Detail {
		case "/tmp/a", "/tmp/b":
			hasNew = true
		case "/tmp/old":
			hasStale = true
		}
	}
	if !hasNew {
		t.Errorf("攻击时间线里没有本次采到的条目：%+v", res.Timeline)
	}
	if hasStale {
		t.Errorf("攻击时间线没重建，仍留着上一次那批已经不在结果里的条目：%+v", res.Timeline)
	}
}

// TestApplyTimelineRescanKeepsOtherDimsIntact 没有重采的维度必须原样保留，且不许再标注一遍。
//
// 重复标注的后果特别隐蔽：银狐/家族标注是「把理由插到最前面 + 分数加 90」，不是幂等的。
// 整份结果重标一次，用户每拖一下天数滑块，同一个进程就往上涨一档、多出一条重复理由，
// 几下之后满屏高危——而那台机器上什么都没变。
func TestApplyTimelineRescanKeepsOtherDimsIntact(t *testing.T) {
	res := rescanTestBase()
	if len(res.Processes) != 1 {
		t.Fatalf("基线数据不对：%d 个进程", len(res.Processes))
	}
	wantScore := res.Processes[0].RiskScore
	wantReasons := len(res.Processes[0].RiskReasons)
	if wantReasons == 0 {
		t.Fatal("基线里的进程没有被标注过，这条测试证明不了任何事")
	}

	ApplyTimelineRescan(&res, TimelineRescan{}, ScanOptions{TimelineDays: 30})

	if len(res.Processes) != 1 || res.Processes[0].Name != "windowsevent.exe" {
		t.Fatalf("没有重采的进程维度被动过了：%+v", res.Processes)
	}
	if got := res.Processes[0].RiskScore; got != wantScore {
		t.Errorf("进程分数被重复标注抬高了：%d → %d（每拖一次天数滑块涨一次）", wantScore, got)
	}
	if got := len(res.Processes[0].RiskReasons); got != wantReasons {
		t.Errorf("进程的风险理由被重复插入：%d 条 → %d 条\n%v",
			wantReasons, got, res.Processes[0].RiskReasons)
	}
	if res.Host.Hostname != "srv-01" || res.ScanTime != "2026-08-01 10:00:00" {
		t.Errorf("报告抬头被快速路径改掉了：%+v / %s", res.Host, res.ScanTime)
	}
}

// TestApplyTimelineRescanRerunsCorrelations 关联研判结论必须跟着重建。
//
// 它的结论挂在 EventLogs 里，而快速路径是整份替换 EventLogs——不重跑就是净丢失，
// 且丢的是这个工具里结论性最强的那几条（「疑似爆破成功入侵」这一类）。这种丢失不会
// 表现为「少了几条日志」，只是研判区忽然空了，没人会把它和拖了一下天数滑块联系起来。
func TestApplyTimelineRescanRerunsCorrelations(t *testing.T) {
	res := rescanTestBase()
	// 构造一组能触发「爆破 + 公网成功登录」关联的日志。
	fresh := TimelineRescan{
		EventLogs: []model.EventLogItem{
			{Time: "2026-08-20 02:00:00", Channel: "btmp", Category: "登录失败", Detail: "203.0.113.9 root 1200 次"},
			{
				Time: "2026-08-20 03:11:00", Channel: "wtmp", Category: "登录成功会话",
				Detail:      "203.0.113.9 root 2026-08-20 03:11",
				RiskReasons: []string{"来自公网 IP 的登录成功"},
			},
		},
	}
	ApplyTimelineRescan(&res, fresh, ScanOptions{TimelineDays: 30})

	got := false
	for _, e := range res.EventLogs {
		if e.Channel == "correlation" {
			got = true
		}
	}
	if !got {
		t.Errorf("重采后没有重跑关联研判：整份 EventLogs 被替换，上一次的研判结论已随之丢失\n%+v", res.EventLogs)
	}
}

// TestApplyTimelineRescanNilResultIsNoop 传 nil 不能 panic。
//
// 快速路径跑在自己的 goroutine 里，那里 panic 不是「这次重采失败」，是整个 Web 端进程
// 退出——用户丢掉的是已经跑完的全部维度，正好是这条快速路径最不该造成的后果。
func TestApplyTimelineRescanNilResultIsNoop(t *testing.T) {
	ApplyTimelineRescan(nil, TimelineRescan{}, ScanOptions{})
}

// rescanStubs 把快速路径的采集函数换成即时返回的桩，并记下各自被调用时收到的天数。
//
// 恢复用 defer 交给调用方：rescanSrc 是包级变量，忘了恢复会让同包后续用例悄悄跑在桩上。
func rescanStubs(t *testing.T, delay time.Duration) (called *[]string, days *[]int) {
	t.Helper()
	orig := rescanSrc
	t.Cleanup(func() { rescanSrc = orig })

	var mu sync.Mutex
	var gotCalled []string
	var gotDays []int
	mark := func(name string, d int) {
		time.Sleep(delay)
		mu.Lock()
		defer mu.Unlock()
		gotCalled = append(gotCalled, name)
		gotDays = append(gotDays, d)
	}
	rescanSrc = rescanFuncs{
		fileTimeline: func(d int) []model.FileTimelineItem {
			mark(shared.PartFileWalk, d)
			return []model.FileTimelineItem{{Path: "/tmp/ft"}}
		},
		eventLogs: func(d int) []model.EventLogItem {
			mark(shared.PartSysLog, d)
			return []model.EventLogItem{{Channel: "auth.log", Detail: "sys"}}
		},
		webSrvLogs: func(d int) []model.EventLogItem {
			mark(middleware.PartServerLog, d)
			return []model.EventLogItem{{Channel: "error.log", Detail: "websrv"}}
		},
		mailLogs: func(d int) []model.EventLogItem {
			mark(mail.PartLog, d)
			return []model.EventLogItem{{Channel: "mail.log", Detail: "mail"}}
		},
		dnsTunnel: func(d int) []model.EventLogItem {
			mark(host.PartDNSTunnel, d)
			return []model.EventLogItem{{Channel: host.PartDNSTunnel, Detail: "dns"}}
		},
		browserHist: func() []model.EventLogItem {
			mark(partBrowserHist, -1) // 这一项与天数无关，用 -1 把它和其余几项区分开
			return []model.EventLogItem{{Channel: "browser", Detail: "hist"}}
		},
		webAccessLog: func(d int) []model.WebLogItem {
			mark(middleware.PartAccessLog, d)
			return []model.WebLogItem{{Source: "access.log", ClientIP: "1.2.3.4"}}
		},
	}
	return &gotCalled, &gotDays
}

// TestRescanTimelineDimsCollectsEveryPart 快速路径要采齐这三个维度的全部片段。
//
// 原来的实现只调了 CollectEventLogs，于是每点一次天数滑块，日志审计维度里的
// Web/中间件日志（nginx error.log、Tomcat 攻击痕迹）与浏览器下载记录就整批消失——
// 它们本来就在这个维度里，只是由另外两个片段采的。用户看到的现象是「天数调大了反而
// 少了几十条」，而最自然的解读恰恰是最错的那个：那段时间没事。
func TestRescanTimelineDimsCollectsEveryPart(t *testing.T) {
	called, days := rescanStubs(t, 0)

	got := RescanTimelineDims(ScanOptions{TimelineDays: 14})

	want := []string{shared.PartFileWalk, shared.PartSysLog, middleware.PartServerLog, mail.PartLog, host.PartDNSTunnel, partBrowserHist, middleware.PartAccessLog}
	for _, w := range want {
		found := false
		for _, c := range *called {
			if c == w {
				found = true
			}
		}
		if !found {
			t.Errorf("片段 %q 没被采集：这一维度会比完整扫描少一整块，且界面上只表现为条数变少", w)
		}
	}
	if len(got.EventLogs) != 5 {
		t.Errorf("日志事件 = %d 条，应为 5 条（系统日志 + Web/中间件 + 邮件服务器 + DNS 隧道 + 浏览器历史）：%+v",
			len(got.EventLogs), got.EventLogs)
	}
	if len(got.FileTimeline) != 1 || len(got.WebLogs) != 1 {
		t.Errorf("文件时间线 / Web 日志没被采到：%d / %d", len(got.FileTimeline), len(got.WebLogs))
	}
	if len(got.Timeouts) != 0 {
		t.Errorf("桩是即时返回的，不该有超时记录：%+v", got.Timeouts)
	}
	// 天数要原样传下去。传 0 的话各片段会退回自己的默认窗口，而那几个默认彼此不同——
	// 用户拖到 90 天，实际查的还是 7 天，且报告里没有任何地方能看出这件事。
	for i, d := range *days {
		if d != 14 && d != -1 {
			t.Errorf("第 %d 个片段收到的天数 = %d，应为 14", i, d)
		}
	}
}

// TestRescanTimelineDimsResetsAbortState 上一次扫描被中断过，不能让这一次直接变空。
//
// 中断通道一旦 close 就一直是 close 状态，要到下一次 shared.ResetAbort 才重建。少了这一句，
// 用户按过一次「停止」之后，往后每一次拖动天数滑块都会立刻「全部片段因中断未执行」，
// 并产出一份格式完好、三个维度全空的结果，覆盖掉原来那份好的——而页面上看不出区别，
// 只是证据没了。这条性质在 TestAbortResetPerScan 里已经为完整扫描钉过一次。
func TestRescanTimelineDimsResetsAbortState(t *testing.T) {
	called, _ := rescanStubs(t, 0)
	shared.ResetAbort()
	defer shared.ResetAbort()
	AbortScan() // 模拟用户在上一次扫描时按了停止

	got := RescanTimelineDims(ScanOptions{TimelineDays: 7})

	if len(*called) == 0 {
		t.Fatalf("上一次的中断状态没被重置，本次一个片段都没采：%+v", got.Timeouts)
	}
	for _, p := range got.Timeouts {
		if p.Aborted {
			t.Errorf("片段被上一次的中断跳过了：%+v", p)
		}
	}
}

// TestRescanTimelineDimsPartsAreTimeboxed 每个片段都必须走 runPart 的超时保护。
//
// 这条路径由界面上的天数滑块触发，用户的心理预期是「换个时间窗再看一眼」，代价感极低，
// 于是会反复点；而它背后跑的是全盘文件遍历和整个 /var/log 的解析，本工具里最容易被
// 断连的网络挂载点卡死的两项。原来这里是三个裸调用：一次点击就能把 Web 端永久挂住，
// 页面上还一直显示「正在扫描」。
func TestRescanTimelineDimsPartsAreTimeboxed(t *testing.T) {
	rescanStubs(t, 2*time.Second) // 桩故意跑得比下面的上限久
	shared.ResetAbort()
	defer shared.ResetAbort()

	got := RescanTimelineDims(ScanOptions{TimelineDays: 7, PartTimeout: 10 * time.Millisecond})

	want := map[string]string{
		shared.PartFileWalk:      model.DimFileTimeline,
		shared.PartSysLog:        model.DimLogAudit,
		middleware.PartServerLog: model.DimLogAudit,
		mail.PartLog:             model.DimLogAudit,
		host.PartDNSTunnel:       model.DimLogAudit,
		partBrowserHist:          model.DimLogAudit,
		middleware.PartAccessLog: model.DimWebLog,
	}
	if len(got.Timeouts) != len(want) {
		t.Fatalf("超时记录 = %d 条，应为 %d 条：%+v", len(got.Timeouts), len(want), got.Timeouts)
	}
	for _, p := range got.Timeouts {
		if want[p.Part] != p.Dimension {
			t.Errorf("片段 %q 挂在维度 %q 下，应为 %q——挂错维度的超时记录没人消费，"+
				"覆盖清单会照旧显示「已执行」", p.Part, p.Dimension, want[p.Part])
		}
		if p.Aborted {
			t.Errorf("卡住被记成了用户中断：%+v。两者对读报告的人意味着完全不同的事——"+
				"一个该去查挂载点，一个说明机器没毛病", p)
		}
		if p.LimitMs <= 0 {
			t.Errorf("超时记录没带上限值，报告里说不出「等了多久才放弃」：%+v", p)
		}
	}
	// 卡住的片段返回零值，不能把上一次的数据当成这一次的。
	if len(got.FileTimeline) != 0 || len(got.EventLogs) != 0 || len(got.WebLogs) != 0 {
		t.Errorf("超时的片段返回了内容：%d / %d / %d",
			len(got.FileTimeline), len(got.EventLogs), len(got.WebLogs))
	}
}

// TestRescanTimelineDimsAnnotatesFreshData 新采到的数据必须当场标注家族与银狐特征。
//
// 快速路径是整份替换这三个维度，替换进去的是刚采上来的裸数据。不标注的话，一个上一次
// 被标成「⚠ 家族特征」的落地文件，拖一下天数滑块就变回一条普通的低危记录——
// 报告里最高信号的那条结论，被一个看起来只是「换个时间窗」的动作抹掉了。
//
// 两个维度分开测，因为两套标注覆盖的维度并不一样：AnnotateSilverFox 不看文件时间线，
// AnnotateFamilies 才看；只测一边会漏掉另一边整个没接上的情况。
func TestRescanTimelineDimsAnnotatesFreshData(t *testing.T) {
	orig := rescanSrc
	t.Cleanup(func() { rescanSrc = orig })
	rescanSrc = rescanFuncs{
		// 落地文件走 AnnotateFamilies（FRP/内网穿透）。
		fileTimeline: func(int) []model.FileTimelineItem {
			return []model.FileTimelineItem{{Path: "/tmp/.cache/frpc.ini"}}
		},
		// 日志条目走 AnnotateSilverFox（银狐落地文件名出现在日志正文里）。
		eventLogs: func(int) []model.EventLogItem {
			return []model.EventLogItem{{Channel: "auth.log", Detail: `执行 C:\ProgramData\Microsoft\System\system.exe`}}
		},
		webSrvLogs:   func(int) []model.EventLogItem { return nil },
		mailLogs:     func(int) []model.EventLogItem { return nil },
		dnsTunnel:    func(int) []model.EventLogItem { return nil },
		browserHist:  func() []model.EventLogItem { return nil },
		webAccessLog: func(int) []model.WebLogItem { return nil },
	}
	shared.ResetAbort()
	defer shared.ResetAbort()

	got := RescanTimelineDims(ScanOptions{TimelineDays: 7})

	if len(got.FileTimeline) != 1 || len(got.EventLogs) != 1 {
		t.Fatalf("桩数据没采到：%d 个文件 / %d 条日志", len(got.FileTimeline), len(got.EventLogs))
	}
	f := got.FileTimeline[0]
	if f.RiskLevel != model.RiskHigh || len(f.RiskReasons) == 0 {
		t.Errorf("命中家族特征的落地文件没被标注：%s（%d 分）%v；"+
			"界面上这条与一个普通的新建文件毫无区别", f.RiskLevel, f.RiskScore, f.RiskReasons)
	}
	e := got.EventLogs[0]
	if e.RiskLevel != model.RiskHigh || !strings.Contains(strings.Join(e.RiskReasons, ""), host.SilverFoxTag) {
		t.Errorf("命中银狐特征的日志没被标注：%s（%d 分）%v", e.RiskLevel, e.RiskScore, e.RiskReasons)
	}
}
