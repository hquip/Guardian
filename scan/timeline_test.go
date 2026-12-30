package scan

import (
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// isCollectionNotice 判断一条文件时间线条目是不是自证声明而非真实文件改动。
//
// 现在有两类，共同点是「这一条不描述一次文件改动」：
//
//	采集受限 —— 没读到（计划任务目录在非管理员身份下拒绝列目录）
//	呈现受限 —— 读到了但没全显示（上报条数触顶，丢弃了低分条目）
//
// 按理由文本判断而不是加一个结构体字段：这类条目的识别标志本来就是那段说明文字，
// 加字段会改 JSON 输出格式，而目前只有测试需要区分。声明文本一旦改动，
// TestWinTaskAccessNoticeIsExplicit 与 TestTimelineTruncNoticeIsSelfDescribing
// 会同时变红，足以定位。
//
// 不改用 ModUnix <= 0 这个更结构化的特征：conffiles_windows_test.go 正是拿本函数豁免
// 「条目必须有时间」那条断言，两边用同一个判据的话那条断言会变成永真。
func isCollectionNotice(it model.FileTimelineItem) bool {
	if strings.Contains(it.Name, "采集受限") || strings.Contains(it.Name, "呈现受限") {
		return true
	}
	for _, r := range it.RiskReasons {
		if strings.Contains(r, "未采集") || strings.Contains(r, "未全部呈现") {
			return true
		}
	}
	return false
}

// TestBuildTimelineSkipsUndatedItems 守的是「声明条目被时间轴静默吞掉」。
//
// 文件时间线里现在有采集受限声明这类无 mtime 的条目。它们 ModUnix=0，按时间升序
// 排会落到 1970 年的最前端，而截断恰好从最前端丢——事件一超上限，最该被看到的
// 「这一项没采到」第一个消失，报告照样完整。
func TestBuildTimelineSkipsUndatedItems(t *testing.T) {
	now := time.Now()
	r := &model.ScanResult{FileTimeline: []model.FileTimelineItem{
		{
			Path: `C:\WINDOWS\System32\Tasks`, Name: "计划任务采集受限",
			RiskLevel: model.RiskMedium, RiskScore: 35,
			RiskReasons: []string{"该结果为「未采集」而非「无可疑计划任务」，不能作为排除依据"},
		},
		{
			Path: "/tmp/evil.sh", Name: "evil.sh",
			ModTime: shared.FmtTime(now), ModUnix: now.Unix(),
			RiskLevel: model.RiskHigh, RiskScore: 80,
		},
	}}

	evs := BuildTimeline(r)
	if len(evs) != 1 {
		t.Fatalf("时间轴应只收有时间的那条，实际 %d 条: %+v", len(evs), evs)
	}
	if evs[0].Summary != "evil.sh" {
		t.Errorf("进时间轴的条目不对: %+v", evs[0])
	}
	for _, e := range evs {
		if e.Unix <= 0 {
			t.Errorf("时间轴里出现无时间事件（会排到 1970 年并被优先截断）: %+v", e)
		}
	}
}

// TestBuildTimelineKeepsRecentOnTruncate 守的是截断方向。
//
// 超出上限时保留的必须是时间最近的那一批。写成 evs[:max] 就变成保留最老的，
// 攻击时间线里最近发生的事件全部消失——而报告照样有一条五百项的完整时间线，
// 看不出少了什么。
func TestBuildTimelineKeepsRecentOnTruncate(t *testing.T) {
	base := time.Now().Add(-24 * time.Hour * 700)
	var items []model.FileTimelineItem
	for i := 0; i < timelineEventMaxItems+50; i++ {
		ts := base.Add(time.Duration(i) * time.Hour)
		items = append(items, model.FileTimelineItem{
			Path: "/tmp/f", Name: "f", ModTime: shared.FmtTime(ts), ModUnix: ts.Unix(),
			RiskLevel: model.RiskLow, RiskScore: 5,
		})
	}
	// 最后一条是最新的，必须活下来。
	newest := items[len(items)-1].ModUnix

	evs := BuildTimeline(&model.ScanResult{FileTimeline: items})
	if len(evs) != timelineEventMaxItems {
		t.Fatalf("截断后应剩 %d 条，实际 %d 条", timelineEventMaxItems, len(evs))
	}
	if evs[len(evs)-1].Unix != newest {
		t.Errorf("最新事件被截掉了：末条 Unix=%d，应为 %d（截断方向反了）",
			evs[len(evs)-1].Unix, newest)
	}
	for i := 1; i < len(evs); i++ {
		if evs[i-1].Unix > evs[i].Unix {
			t.Fatalf("时间轴未按时间升序: 第 %d 条 > 第 %d 条", i-1, i)
		}
	}
}

// TestBuildTimelineUsesTrustedTimeWhenTimestomped 守 timestomping 条目的入线位置。
//
// mtime 被判定不可信时必须按 ctime/创建时间排，否则分析员按一个伪造的时间去关联
// 日志、划定入侵窗口，结论整体偏掉——攻击者改时间戳图的正是这个效果。
func TestBuildTimelineUsesTrustedTimeWhenTimestomped(t *testing.T) {
	fake := time.Now().Add(-24 * time.Hour * 365) // 伪造成一年前
	real := time.Now().Add(-2 * time.Hour)        // 真实落地时间
	r := &model.ScanResult{FileTimeline: []model.FileTimelineItem{{
		Path: "/tmp/evil.sh", Name: "evil.sh",
		ModTime: shared.FmtTime(fake), ModUnix: fake.Unix(),
		Timestomp: true, TrustTime: shared.FmtTime(real), TrustUnix: real.Unix(),
		TrustSource: "ctime", RiskLevel: model.RiskHigh, RiskScore: 80,
	}}}

	evs := BuildTimeline(r)
	if len(evs) != 1 {
		t.Fatalf("应有 1 条事件，实际 %d", len(evs))
	}
	if evs[0].Unix != real.Unix() {
		t.Errorf("入线时间用了伪造的 mtime（%d），应按可信时间 %d 排",
			evs[0].Unix, real.Unix())
	}
	// 原 mtime 必须留在 detail 里，否则篡改动作本身在报告里不可见。
	if !strings.Contains(evs[0].Detail, shared.FmtTime(fake)) {
		t.Errorf("detail 里没有保留被篡改的原 mtime: %q", evs[0].Detail)
	}
}
