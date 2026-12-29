package report

import (
	"strings"
	"testing"

	"guardian/internal/collector"
)

// 同 runtimeenv_render_test.go 的理由：模板对 .Res.TimeoutHeadline 的引用只在
// Execute 那一刻才被校验。方法改名或删掉，编译、vet、单元测试全是绿的，只有
// 真渲染一次才会红——而超时声明恰恰是「不显示也没人会发现」的那一类东西。

func TestHTMLRendersTimeoutDeclaration(t *testing.T) {
	res := collector.ScanResult{
		Host: collector.HostInfo{Hostname: "srv-01"},
		Timeouts: []collector.TimedOutPart{
			{Dimension: "文件时间线", Part: "文件遍历", LimitMs: 540000},
		},
	}
	data, err := HTML(res)
	if err != nil {
		t.Fatalf("HTML 渲染失败：%v", err)
	}
	body := string(data)
	for _, want := range []string{"文件时间线", "文件遍历", "数字是不完整的", "不是「没发现」"} {
		if !strings.Contains(body, want) {
			t.Errorf("报告里没有出现 %q", want)
		}
	}
	// 必须排在统计卡片之前。卡住的采集会让下面的数字变小甚至归零，而小和零
	// 看上去就是「干净」——声明放到数字后面，读的人已经先松一口气了。
	if i, j := strings.Index(body, "数字是不完整的"), strings.Index(body, `class="cards"`); i < 0 || j < 0 || i > j {
		t.Errorf("超时声明没有排在统计卡片之前（声明 %d，卡片 %d）", i, j)
	}
}

func TestHTMLNoTimeoutNoBanner(t *testing.T) {
	// 没有超时是常态。常态挂红条会让红条失去意义，真出事那次就没人当回事了。
	data, err := HTML(collector.ScanResult{Host: collector.HostInfo{Hostname: "srv-01"}})
	if err != nil {
		t.Fatalf("HTML 渲染失败：%v", err)
	}
	if strings.Contains(string(data), "数字是不完整的") {
		t.Error("没有任何采集超时，报告里却挂上了超时警示")
	}
}
