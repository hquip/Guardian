package scan

import (
	"testing"
	"time"

	"guardian/collector/shared"
)

// normDays 是全项目回溯天数的唯一收口，被每个 Collect* 内部调用，此前没有任何测试。
// 这一组守的是三件事：默认值没被改动、命令行 -days 真的生效、越界输入不会把窗口算穿。

// TestNormDaysDefault 守内置默认值。
//
// 单独测它是因为这个数字曾经被注释说错过：ScanOptions.TimelineDays 的注释写「0 = 默认
// 7 天」而实际是 30，下游据此推断「查不到一个月前的事件是因为超出窗口」就会放弃一条
// 本该继续查的线索。数字只有这一个出处，测试把它钉住。
func TestNormDaysDefault(t *testing.T) {
	shared.SetDefaultTimelineDays(0)
	if got := shared.NormDays(0); got != shared.ForensicRecentDays {
		t.Errorf("normDays(0) = %d，应为内置默认 %d", got, shared.ForensicRecentDays)
	}
	if got := shared.NormDays(-1); got != shared.ForensicRecentDays {
		t.Errorf("normDays(-1) = %d，负数也应落到内置默认 %d", got, shared.ForensicRecentDays)
	}
}

// TestNormDaysGlobalDefaultApplies 守命令行 -days 这条链路。
//
// 这个 flag 此前压根不存在：ScanOptions.TimelineDays 全链路都在用、Web 端两处扫描也都
// 填了，唯独命令行没有入口，于是 -cli / -json / -out 永远锁死在 30 天。入侵发生在一个
// 月以前时命令行用户没有任何办法把窗口拉长，而报告不会说「窗口不够」，只会显示查不到。
func TestNormDaysGlobalDefaultApplies(t *testing.T) {
	defer shared.SetDefaultTimelineDays(0) // 包级状态，别泄漏给其他测试
	shared.SetDefaultTimelineDays(90)

	if got := shared.NormDays(0); got != 90 {
		t.Errorf("设了全局 90 天后 normDays(0) = %d，命令行 -days 没有生效", got)
	}
	// 显式指定必须压过全局默认：Web 端「近 7 天」的下拉框走的是这条路，
	// 被命令行的 -days 90 覆盖掉的话，界面选了 7 天却查了 90 天。
	if got := shared.NormDays(7); got != 7 {
		t.Errorf("normDays(7) = %d，显式指定应优先于全局默认", got)
	}
}

// TestNormDaysClampsOverflow 守的是一个会静默清空结果的溢出。
//
// withinDays 用 time.Duration(days)*24*time.Hour 算窗口，而 time.Duration 是 int64 纳秒：
// 天数超过约 10.7 万时这个乘法翻成负数，time.Since(t) <= 负数 恒为 false，于是每一个文件
// 都被判定为「不在窗口内」。
//
// 失效方向是最坏的那种：用户的意图是把范围扩到最大，拿到的却是零条结果，而空结果在界面上
// 与「这台机器很干净」完全一样，且没有任何报错告诉他窗口已经算穿了。
//
// 测试先证明这个危险是真的（溢出确实发生），再证明 normDays 挡住了它——只断言后半截的话，
// 哪天 time.Duration 换了宽度，测试会继续通过而它守的东西已经不存在了。
func TestNormDaysClampsOverflow(t *testing.T) {
	defer shared.SetDefaultTimelineDays(0)

	// 用变量而非常量：常量表达式的溢出是编译期错误，编不过就测不到运行期行为。
	huge := 200000
	if time.Duration(huge)*24*time.Hour > 0 {
		t.Fatalf("前提不成立：%d 天没有让窗口计算溢出，这个测试守的失效模式已不存在，"+
			"需要重新确认 timelineDaysMax 的必要性", huge)
	}

	justWritten := time.Now().Add(-time.Minute)
	// 溢出后的裸天数：一个一分钟前写入的文件被判为「不在最近 20 万天内」。
	if shared.WithinDays(justWritten, huge) {
		t.Skip("该平台上 withinDays 对越界天数仍然正确，溢出前提不成立")
	}
	// 经过收口之后必须恢复正常。
	if !shared.WithinDays(justWritten, shared.NormDays(huge)) {
		t.Errorf("normDays(%d) = %d，夹取后一分钟前的文件仍被判为不在窗口内——"+
			"上限失效，越界天数会让整个时间窗过滤反向失效、报告变空", huge, shared.NormDays(huge))
	}
	if got := shared.NormDays(huge); got != shared.TimelineDaysMax {
		t.Errorf("normDays(%d) = %d，应夹到上限 %d", huge, got, shared.TimelineDaysMax)
	}
	// 全局默认这条路径同样要夹：SetDefaultTimelineDays 是命令行直连的入口。
	shared.SetDefaultTimelineDays(huge)
	if got := shared.NormDays(0); got != shared.TimelineDaysMax {
		t.Errorf("SetDefaultTimelineDays(%d) 后 normDays(0) = %d，应夹到上限 %d——"+
			"命令行 -days 是绕过采集侧夹取的另一条入口", huge, got, shared.TimelineDaysMax)
	}
}

// TestClampTimelineDaysKeepsZero 守 Web 端入口的夹取语义。
//
// ClampTimelineDays 必须保留 0：对 Web 端来说 0 的意思是「跟随默认」，替换成具体天数会
// 让页面上的天数选择器显示一个用户没选过的值。它只负责砍掉越界输入，让页面显示的天数与
// 实际生效的天数一致——用户填 999999 却看到「999999 天」而实际采集 3650 天，是界面说谎。
func TestClampTimelineDaysKeepsZero(t *testing.T) {
	cases := []struct {
		in, want int
		why      string
	}{
		{0, 0, "0 是「跟随默认」，不能被替换成具体天数"},
		{-5, 0, "负数按未指定处理"},
		{7, 7, "合法值原样透传"},
		{shared.TimelineDaysMax, shared.TimelineDaysMax, "上限本身是合法值"},
		{shared.TimelineDaysMax + 1, shared.TimelineDaysMax, "越界夹到上限"},
		{1 << 40, shared.TimelineDaysMax, "远超上限的输入同样夹住，否则窗口计算会溢出"},
	}
	for _, c := range cases {
		if got := shared.ClampTimelineDays(c.in); got != c.want {
			t.Errorf("ClampTimelineDays(%d) = %d，应为 %d（%s）", c.in, got, c.want, c.why)
		}
	}
}
