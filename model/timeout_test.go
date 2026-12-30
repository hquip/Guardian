package model

import (
	"slices"
	"strings"
	"testing"
)

func TestTimeoutHeadlineAndScope(t *testing.T) {
	reasonContains := func(reasons []string, want string) bool {
		return slices.ContainsFunc(reasons, func(s string) bool { return strings.Contains(s, want) })
	}

	// 没有超时是常态，常态不该在报告顶部占一行——声明的分量来自它的稀有。
	if h := timeoutHeadline(nil); h != "" {
		t.Errorf("没有超时却产出了声明：%q", h)
	}
	if s := timeoutScope(nil); s != nil {
		t.Errorf("没有超时却产出了范围说明：%v", s)
	}

	parts := []TimedOutPart{
		{Dimension: "文件时间线", Part: "遍历磁盘", LimitMs: 540000},
		{Dimension: "自启/持久化", Part: "Webshell 扫描", LimitMs: 180000},
	}
	h := timeoutHeadline(parts)
	for _, want := range []string{"2 个采集片段", "文件时间线", "自启/持久化"} {
		if !strings.Contains(h, want) {
			t.Errorf("概括里缺 %q：%s", want, h)
		}
	}

	scope := timeoutScope(parts)
	// 最要紧的一句：空的含义是「没查完」而不是「没发现」。整套机制就是为了
	// 拦住这一下误读，它自己首先得把话说出来。
	if !reasonContains(scope, "不是「没发现」") {
		t.Errorf("没有点明空结果的含义：%v", scope)
	}
	if !reasonContains(scope, "-timeout") {
		t.Errorf("没有给出补齐办法：%v", scope)
	}
	// 被放弃的 goroutine 仍在后台跑，内存偏高是预期行为——不说清楚会被当成泄漏去查。
	if !reasonContains(scope, "无法强制中断") {
		t.Errorf("没有说明放弃等待的真实语义：%v", scope)
	}
	if !reasonContains(scope, "遍历磁盘") {
		t.Errorf("没有逐条列出超时片段：%v", scope)
	}
}
