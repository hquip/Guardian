package forensics

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

type timelineTestFileInfo struct {
	os.FileInfo
	mode os.FileMode
}

func (f timelineTestFileInfo) Mode() os.FileMode { return f.mode }

func TestFileTimelineScoresOnlyRegularFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.sh")
	if err := os.WriteFile(path, []byte("sample"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cutoff := now.Add(-time.Hour)
	if _, ok := ScoreTimelineFile(path, info, now, cutoff, map[string]string{}); !ok {
		t.Fatal("regular script was skipped")
	}
	for _, mode := range []os.FileMode{os.ModeNamedPipe, os.ModeSocket, os.ModeDevice, os.ModeSymlink} {
		if _, ok := ScoreTimelineFile(path, timelineTestFileInfo{info, mode}, now, cutoff, map[string]string{}); ok {
			t.Errorf("unexpected timeline entry for non-regular mode %v", mode)
		}
	}
	if head := shared.ReadHead(path, 3); string(head) != "sam" {
		t.Errorf("regular file head = %q, want sam", head)
	}
	for _, path := range []string{dir, filepath.Join(dir, "missing")} {
		if head := shared.ReadHead(path, 3); head != nil {
			t.Errorf("head of %q = %q, want nil", path, head)
		}
	}
}

// TestTimelineTruncNoticeIsSelfDescribing 守截断声明的内容。
//
// 声明的价值全在文本里：它要让读的人明白「这份清单是截断过的」以及「条目数不能当作
// 排查完整度」。少一句话就退化成一条看不懂的普通条目，而这条声明本身就是为了防止
// 误读而存在的。
func TestTimelineTruncNoticeIsSelfDescribing(t *testing.T) {
	it := timelineTruncNotice(3342, TimelineMaxItems, 365)

	if !isCollectionNotice(it) {
		t.Error("声明条目没被 isCollectionNotice 认出来——它会被当成一次真实的文件改动，" +
			"进而参与时间关联分析")
	}
	// 没有时间是有意的：截断不是一次文件改动，给它编一个时刻就是伪造证据。
	// BuildTimeline 靠 ModUnix <= 0 把它挡在攻击时间线之外。
	if it.ModUnix != 0 || it.ModTime != "" {
		t.Errorf("声明条目带了时间（ModUnix=%d ModTime=%q），会被排进攻击时间线", it.ModUnix, it.ModTime)
	}

	// -table filetimeline 的 TSV 只有 modTime/trustTime/risk/path/size 五列，不含 Name
	// 与 RiskReasons。Path 必须自解释，否则下游 grep/awk 看到的是一行无意义的占位符。
	for _, want := range []string{"声明", "触顶", "3342"} {
		if !strings.Contains(it.Path, want) {
			t.Errorf("Path 缺少关键信息 %q，TSV 下游读不懂这一行：%q", want, it.Path)
		}
	}

	all := strings.Join(it.RiskReasons, "\n")
	for _, want := range []string{
		"未全部呈现",        // 这是「不完整」而非「只有这些」
		"不能作为排查完整度的依据", // 直接点明最容易出现的误读
		"高风险条目不会因此丢失",  // 说清截断的方向，免得读的人以为证据随机丢
		"不能读成",         // 针对「调大 -days 条数不变」这个具体场景
	} {
		if !strings.Contains(all, want) {
			t.Errorf("声明理由里缺少 %q，读的人无从判断这份清单缺了什么：\n%s", want, all)
		}
	}
	if it.RiskScore <= 0 {
		t.Error("声明条目风险分为 0，在按分数排序/过滤的界面上会被当成无关项隐藏")
	}
}

// TestApplyTimelineCapBothDirections 用构造数据钉住截断的两个方向。
//
// 必须脱离真机才能测全：本机的候选条目稳定超过上限，「未触顶」那条路径在这台机器上永远
// 走不到。实测验证过这个盲区——把触顶判定改成 if true 注入一个必然误报，只依赖真机的
// 测试照样全绿。
func TestApplyTimelineCapBothDirections(t *testing.T) {
	mkItems := func(n int) []model.FileTimelineItem {
		out := make([]model.FileTimelineItem, n)
		for i := range out {
			out[i] = model.FileTimelineItem{Name: "f" + shared.Itoa(i), Path: "/tmp/f" + shared.Itoa(i), ModUnix: int64(i + 1)}
		}
		return out
	}
	countNotices := func(items []model.FileTimelineItem) int {
		n := 0
		for _, it := range items {
			if strings.Contains(it.Name, "呈现受限") {
				n++
			}
		}
		return n
	}

	// —— 未触顶：不得产出声明 ——
	// 误报方向：凭空声明「有证据被丢弃」会让人去追一批并不存在的条目。
	for _, n := range []int{0, 1, TimelineMaxItems - 1, TimelineMaxItems} {
		got := applyTimelineCap(mkItems(n), 30)
		if len(got) != n {
			t.Errorf("%d 条（未超上限 %d）被改成了 %d 条", n, TimelineMaxItems, len(got))
		}
		if c := countNotices(got); c != 0 {
			t.Errorf("%d 条未达上限却产出了 %d 条截断声明", n, c)
		}
	}

	// —— 触顶：声明必须存在、恰好一条、在首位，且丢弃数准确 ——
	const over = TimelineMaxItems + 137
	got := applyTimelineCap(mkItems(over), 365)
	if len(got) != TimelineMaxItems+1 {
		t.Fatalf("%d 条截断后共 %d 条，应为上限 %d + 1 条声明——数量不对说明声明是在截断"+
			"之前构造的（那样它自己会被截掉）或追加了多次", over, len(got), TimelineMaxItems)
	}
	if c := countNotices(got); c != 1 {
		t.Errorf("触顶后有 %d 条声明，应恰好 1 条", c)
	}
	if !strings.Contains(got[0].Name, "呈现受限") {
		t.Errorf("声明不在首位，首条是 %q", got[0].Name)
	}
	if !strings.Contains(got[0].Path, shared.Itoa(over-TimelineMaxItems)) {
		t.Errorf("声明里的丢弃条数不对，应为 %d：%q", over-TimelineMaxItems, got[0].Path)
	}
	// 保留的必须是原清单的前 N 条（排序已在调用方做完，这里不得重排）。
	if got[1].Name != "f0" {
		t.Errorf("截断后首条真实条目是 %q，应为 f0——截断不该改变已排好的顺序", got[1].Name)
	}
}

// TestFileTimelineDeclaresTruncation 在真机上验证截断与声明的一致性。
//
// 这个上限在真实机器上很容易撞到——本机默认 7 天窗口的候选就有 982 条、丢弃 582 条，
// 而在补上声明之前，撞上限与没撞上限在报告里完全一样。
//
// 断言写成条件式：条目是否触顶取决于机器，在干净的小机器上不该失败。真正要钉住的是
// 「触顶 ⇒ 有声明且在首位」和「没触顶 ⇒ 没有声明」这两个方向都不许错。
func TestFileTimelineDeclaresTruncation(t *testing.T) {
	got := CollectFileTimeline(0, nil)

	var notices int
	for _, it := range got {
		if isCollectionNotice(it) && strings.Contains(it.Name, "呈现受限") {
			notices++
		}
	}

	switch {
	case len(got) > TimelineMaxItems:
		// 触顶了。声明必须存在、必须恰好一条、且必须在最前面。
		if notices != 1 {
			t.Errorf("清单有 %d 条（超过上限 %d）却有 %d 条截断声明，应恰好 1 条——"+
				"0 条意味着截断没有被声明，多条意味着重复追加", len(got), TimelineMaxItems, notices)
		}
		if !strings.Contains(got[0].Name, "呈现受限") {
			t.Errorf("截断声明不在首位（首条是 %q）。放在末尾实测是第 402 行，"+
				"一份 400 条的表格里没人会看到最后一行", got[0].Name)
		}
		// 声明自己不能把清单顶出上限之外：它是在截断之后追加的，总数应为上限 + 1。
		if len(got) != TimelineMaxItems+1 {
			t.Errorf("清单共 %d 条，应为上限 %d + 1 条声明。数量不对说明声明是在截断之前"+
				"构造的（那样它自己会被截掉）或追加了多次", len(got), TimelineMaxItems)
		}
	case len(got) == 0:
		t.Skip("本机没有采到任何文件时间线条目，无法验证截断行为")
	default:
		// 没触顶。此时出现声明就是误报——它会让人以为有证据被丢弃了。
		if notices != 0 {
			t.Errorf("清单只有 %d 条（未达上限 %d）却产出了 %d 条截断声明，"+
				"这会让人以为有条目被丢弃", len(got), TimelineMaxItems, notices)
		}
	}
}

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
