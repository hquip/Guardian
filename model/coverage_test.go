package model

import (
	"strings"
	"testing"
)

func findCoverage(items []CoverageItem, dim string) (CoverageItem, bool) {
	for _, it := range items {
		if it.Dimension == dim {
			return it, true
		}
	}
	return CoverageItem{}, false
}

func TestCoverageCoversEveryDimension(t *testing.T) {
	got := BuildCoverage("linux", &ScanResult{}, nil, nil)
	if len(got) != len(coverageDims) {
		t.Fatalf("清单 %d 项，维度表 %d 项", len(got), len(coverageDims))
	}
	for _, it := range got {
		if it.Dimension == "" || it.Status == "" {
			t.Errorf("维度名或状态为空: %+v", it)
		}
	}
	if BuildCoverage("linux", nil, nil, nil) != nil {
		t.Error("传入 nil 结果时应返回 nil，不应构造出一份声称查过什么的清单")
	}
}

// TestCoverageTimeoutStatus 卡住的维度不能显示成「已执行 0 条」。
//
// 这是这份清单里最难识破的一种失真：维度在清单上、状态是已执行、数字也是真的，
// 每一处单看都没问题，但那个 0 的真实含义是「磁盘卡住了，什么都没查到」。
// 前两种失真（被跳过、平台不支持）至少还有个显眼的状态串提示，这一种什么都没有。
func TestCoverageTimeoutStatus(t *testing.T) {
	res := &ScanResult{
		Persistence: make([]PersistenceItem, 12),
		Timeouts: []TimedOutPart{
			{Dimension: "文件时间线", Part: "文件遍历", LimitMs: 540000},
			{Dimension: "自启/持久化", Part: "Webshell 扫描", LimitMs: 540000},
		},
	}
	got := BuildCoverage("linux", res, nil, nil)

	ft, ok := findCoverage(got, "文件时间线")
	if !ok || ft.Status != CoverageTimeout {
		t.Errorf("超时的文件时间线状态 = %q，应为 %q", ft.Status, CoverageTimeout)
	}
	// Ran() 是三处渲染代码共用的判断，超时必须算「没跑完」。
	if ft.Ran() {
		t.Error("超时的维度 Ran() 返回真——界面上会把它算进「已执行」")
	}

	p, _ := findCoverage(got, "自启/持久化")
	if p.Status != CoverageTimeout {
		t.Errorf("自启/持久化状态 = %q", p.Status)
	}
	// 计数不能清零：这个维度由十来个子采集拼成，卡住一个不代表另外几个没采到东西，
	// 清零会把已经拿到的真证据一起抹掉。
	if p.Count != 12 {
		t.Errorf("已采到的 12 条被清零成了 %d——卡住一个子采集不该抹掉其余的结果", p.Count)
	}
	if !strings.Contains(p.Note, "Webshell 扫描") {
		t.Errorf("说明里没点名是哪个片段卡住的：%s", p.Note)
	}
	if !strings.Contains(p.Note, "不是「没发现」") {
		t.Errorf("说明里没有点破空结果的真实含义：%s", p.Note)
	}
	if !strings.Contains(p.Note, "-timeout") {
		t.Errorf("说明里没有给出补齐办法：%s", p.Note)
	}
	// 原有的常规说明要保留：读的人需要同时知道「本该查什么」和「这次差了哪块」。
	if !strings.Contains(p.Note, "KYSEC") {
		t.Errorf("超时说明把该维度原有的覆盖说明整个替换掉了：%s", p.Note)
	}

	// 没卡住的维度不受影响。
	if acct, _ := findCoverage(got, "账号安全"); acct.Status != CoverageDone {
		t.Errorf("无关维度被带累成了 %q", acct.Status)
	}
}
