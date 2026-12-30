package forensics

import (
	"strings"
	"testing"

	"guardian/collector/shared"
	"guardian/model"
)

// 无 build tag：截断与声明是双平台共用的，两边都该跑。

// capTestEvents 造 n 条分数递减的假事件，用来验截断保留的是哪一头。
func capTestEvents(n int) []model.EventLogItem {
	out := make([]model.EventLogItem, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, model.EventLogItem{
			Time:      "2026-08-27 10:00:00",
			Channel:   "auth.log",
			Category:  "假事件",
			Detail:    "no." + shared.Itoa(i),
			RiskScore: n - i, // 已按降序排好，模拟调用方传进来的状态
		})
	}
	return out
}

func capTestFindNotice(items []model.EventLogItem) (model.EventLogItem, int) {
	for i, it := range items {
		if it.Channel == "采集声明" {
			return it, i
		}
	}
	return model.EventLogItem{}, -1
}

// 未触顶时不得产出声明。这个方向和触顶方向一样重要：凭空多出一条「有证据被丢弃」，
// 会让人去追一批并不存在的条目，而在一台日志足够多的机器上，只测触顶方向的话
// 把判定条件改成 if true 也照样全绿。
func TestApplyEventLogCapSilentWhenUnderLimit(t *testing.T) {
	in := capTestEvents(10)
	got := ApplyEventLogCap(in, 100)
	if len(got) != 10 {
		t.Fatalf("未触顶却改了条目数: got %d, want 10", len(got))
	}
	if _, at := capTestFindNotice(got); at >= 0 {
		t.Fatalf("未触顶却产出了截断声明（第 %d 条）: %+v", at, got[at])
	}
}

// 边界：正好等于上限不算触顶，一条都没丢就不该声明丢了东西。
func TestApplyEventLogCapExactLimitIsNotTruncation(t *testing.T) {
	got := ApplyEventLogCap(capTestEvents(50), 50)
	if len(got) != 50 {
		t.Fatalf("正好满额却改了条目数: got %d, want 50", len(got))
	}
	if _, at := capTestFindNotice(got); at >= 0 {
		t.Fatalf("正好满额却声明了截断: %+v", got[at])
	}
}

// 触顶时：声明必须在最前面，且丢弃数/保留数要和实际对得上。
//
// 「在最前面」不是排版偏好。它是关于整份清单的元信息，排在末尾等于没写——一份 300 行
// 的表格最后一行没人看到，而这条声明的全部价值就在于让人在读结论之前先知道结论不完整。
func TestApplyEventLogCapNoticeIsFirstAndCountsAreHonest(t *testing.T) {
	got := ApplyEventLogCap(capTestEvents(420), 300)
	if len(got) != 301 {
		t.Fatalf("截断后条目数不对: got %d, want 301（300 条 + 1 条声明）", len(got))
	}
	notice, at := capTestFindNotice(got)
	if at != 0 {
		t.Fatalf("截断声明不在最前面: at=%d", at)
	}
	// 数字必须能对上：说丢了 120 条，就得真的是 420-300。写错了比不写更糟，
	// 因为它是一句具体的、看起来可信的话。
	if !strings.Contains(notice.Detail, "120") {
		t.Fatalf("声明里的丢弃条数不对，Detail=%q（应含 120）", notice.Detail)
	}
	if !strings.Contains(notice.Detail, "300") {
		t.Fatalf("声明里的保留条数不对，Detail=%q（应含 300）", notice.Detail)
	}
	// 保留的必须是高分那一头：截断方向错了的话，报告会只剩噪声。
	if got[1].RiskScore != 420 {
		t.Fatalf("截断丢的是高分条目: 首条 score=%d, want 420", got[1].RiskScore)
	}
	if got[300].RiskScore != 121 {
		t.Fatalf("截断边界不对: 末条 score=%d, want 121", got[300].RiskScore)
	}
}

// 声明必须至少是 medium，否则它在控制台与 HTML 报告里根本不出现。
//
// report.go 的 printText 和 HighEvents 都只列 high/medium 的事件。一条 0 分的
// 「结论不完整」声明会被过滤掉，只在 -table eventlogs 的 TSV 里留下——而最需要看到
// 这句话的人，恰恰是直接读报告结论的那个人。
func TestEventLogTruncNoticeIsVisibleInReport(t *testing.T) {
	n := eventLogTruncNotice(120, 300)
	if n.RiskScore < shared.RiskMediumMin {
		t.Fatalf("截断声明分数 %d 低于 medium 门槛 %d，会被报告过滤掉", n.RiskScore, shared.RiskMediumMin)
	}
	if n.RiskLevel != model.RiskMedium && n.RiskLevel != model.RiskHigh {
		t.Fatalf("截断声明等级 %q 不会进 HighEvents", n.RiskLevel)
	}
}

// Detail 必须自解释。-table eventlogs 导出的 TSV 只有 time/channel/risk/category/detail
// 五列，不含 RiskReasons——写在 reasons 里的四条说明在 TSV 里全部丢失，而 TSV 正是
// 拿去 grep/awk 做批量筛查的那条路径。这条断言钉的就是「别把话只说在 reasons 里」。
func TestEventLogTruncNoticeSurvivesTSVColumns(t *testing.T) {
	n := eventLogTruncNotice(120, 300)
	if n.Category == "" || n.Detail == "" {
		t.Fatalf("声明的 TSV 可见字段为空: category=%q detail=%q", n.Category, n.Detail)
	}
	// 只看 TSV 那五列，也得能读出「这不是一条事件」和「清单不完整」。
	if !strings.Contains(n.Detail, "采集声明") {
		t.Fatalf("Detail 未表明自己不是事件: %q", n.Detail)
	}
	if !strings.Contains(n.Detail, "触顶") && !strings.Contains(n.Detail, "丢弃") {
		t.Fatalf("Detail 未说明清单被截断: %q", n.Detail)
	}
}

// 声明没有发生时刻，Time 必须留空。填一个「现在」会让它混进时间线被当成真实事件，
// 而它恰恰是唯一一条不该出现在时间轴上的条目。
func TestEventLogTruncNoticeHasNoTime(t *testing.T) {
	if got := eventLogTruncNotice(1, 1).Time; got != "" {
		t.Fatalf("截断声明带了时刻 %q，会混进时间线", got)
	}
}
