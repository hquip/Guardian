package scan

import (
	"runtime"
	"strings"
	"testing"

	"guardian/collector/ad"
	"guardian/collector/host"
	"guardian/collector/shared"
	"guardian/model"
)

// TestPlatformGapsDeclaredForThisBuild 本平台编译进来的空壳实现必须都有声明。
//
// 这一条钉的是最初那个洞：Windows 上 CollectHiddenProcs / CollectRootkitExtra 是
// return nil，覆盖清单却照样显示「自启/持久化 已执行 138 条」，报告里一个字都不提。
//
// 表按 GOOS 写死、并且断言总数相等，是要把两个方向的漂移都变成测试失败：补了实现
// 忘了删声明，报告会继续声明一件不成立的事，让人放弃去看真实存在的结果；反过来
// 新增声明忘了更新这张表，则是在放任声明蔓延——缺口声明的分量来自稀有，掺进
// 必然为真的条目只会把真正的缺口淹掉（见 cnsec_other.go 里不声明的理由）。
func TestPlatformGapsDeclaredForThisBuild(t *testing.T) {
	want := map[string][]string{
		"windows": {host.PartHiddenProcs, host.PartRootkit, "DDoS 网络协议栈"},
		"linux":   {host.PartSilverFox, ad.Part},
	}[runtime.GOOS]
	if want == nil {
		t.Skipf("%s 非主要支持平台", runtime.GOOS)
	}
	got := map[string]bool{}
	for _, p := range shared.UnsupportedParts() {
		got[p.Part] = true
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("%s 上「%s」是空壳实现却没有声明——覆盖清单会把它算进「已执行」的条目里", runtime.GOOS, w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%s 上声明了 %d 项，预期 %d 项：%v；新增声明请先确认它会让读报告的人产生错误期待，再更新这张表",
			runtime.GOOS, len(got), len(want), got)
	}
}

// TestPlatformGapsTargetRealDimensions 声明必须挂在真实维度上，并且带替代手段。
func TestPlatformGapsTargetRealDimensions(t *testing.T) {
	cov := buildCoverageFor(runtime.GOOS, ScanOptions{}, &model.ScanResult{})
	for _, p := range shared.UnsupportedParts() {
		if _, ok := findCoverage(cov, p.Dimension); !ok {
			t.Errorf("声明「%s」挂在维度 %q 上，而覆盖清单里没有这个维度——它永远不会被显示出来",
				p.Part, p.Dimension)
		}
		if p.Reason == "" {
			t.Errorf("「%s」只说了没有、没说该怎么查——把问题原样丢回给读报告的人，等于没声明", p.Part)
		}
	}
}

// TestUnsupportedListReturnsCopy 声明表不能被调用方改掉。
func TestUnsupportedListReturnsCopy(t *testing.T) {
	got := shared.UnsupportedParts()
	if len(got) == 0 {
		t.Skipf("%s 上没有缺口声明", runtime.GOOS)
	}
	got[0].Part = "被篡改的片段名"
	if shared.UnsupportedParts()[0].Part == "被篡改的片段名" {
		t.Error("返回的是底层数组本身，任何拿到结果的人都能改掉全局声明")
	}
}

// TestCoverageNoteDeclaresPlatformGap 缺口必须出现在覆盖清单的说明里。
func TestCoverageNoteDeclaresPlatformGap(t *testing.T) {
	res := &model.ScanResult{
		Persistence: make([]model.PersistenceItem, 138),
		Unsupported: []model.UnsupportedPart{
			{Dimension: model.DimPersistence, Part: host.PartHiddenProcs, Reason: "枚举隐藏进程需要内核视角"},
			{Dimension: model.DimPersistence, Part: host.PartRootkit, Reason: "Windows 的对应面是恶意驱动与内核回调挂钩"},
		},
	}
	got := buildCoverageFor("windows", ScanOptions{}, res)
	p, ok := findCoverage(got, model.DimPersistence)
	if !ok {
		t.Fatalf("覆盖清单里没有 %s", model.DimPersistence)
	}

	// 状态仍是「已执行」，计数照实保留：这个维度真的跑了九个片段、采到 138 条。
	// 谎报成未执行会让人白重扫一次，而重扫补不回这两项——那是能力边界，不是本次异常。
	if p.Status != model.CoverageDone {
		t.Errorf("有片段级缺口的维度状态 = %q，应仍为 %q：它确实执行了", p.Status, model.CoverageDone)
	}
	if p.Count != 138 {
		t.Errorf("已采到的 138 条被改成了 %d", p.Count)
	}
	for _, part := range []string{host.PartHiddenProcs, host.PartRootkit} {
		if !strings.Contains(p.Note, part) {
			t.Errorf("说明里没点名「%s」没查：%s", part, p.Note)
		}
	}
	if !strings.Contains(p.Note, "需要内核视角") {
		t.Errorf("说明里没给出替代取证手段：%s", p.Note)
	}
	// 原有的常规说明不能被顶掉：读的人需要同时知道这个维度平时管什么、这次缺了哪块。
	if !strings.Contains(p.Note, "KYSEC") {
		t.Errorf("缺口说明把该维度原有的覆盖说明整个替换掉了：%s", p.Note)
	}
}

// TestGapNoteDoesNotAdviseRetry 缺口说明不能把人支去重扫。
//
// 这是它与超时说明唯一不能混的地方，也是把两者分成两套措辞的全部理由。超时说
// 「调大 -timeout 重扫」是对的，缺口说同一句话就是让人去做一件做不到的事：重扫
// 一万次，Windows 上也不会多出一条 rootkit 检测结果，而那段时间本可以拿去开
// PCHunter。
func TestGapNoteDoesNotAdviseRetry(t *testing.T) {
	n := model.MergeGapNote("", []model.UnsupportedPart{{Part: host.PartRootkit, Reason: "需内核态检测"}})
	if !strings.Contains(n, "重扫或调大 -timeout 都不会让它们出现") {
		t.Errorf("缺口说明没点破「重扫无用」：%s", n)
	}
	if !strings.Contains(n, "不是本次没查到") {
		t.Errorf("缺口说明没把「没有这项能力」和「查了没发现」分开：%s", n)
	}
	if strings.Contains(n, "调大单项上限后重扫") {
		t.Errorf("缺口说明混进了超时那套补救话术：%s", n)
	}
}

// TestGapNoteSurvivesTimeout 维度同时超时和有缺口时，两段说明都要在。
//
// 这一条钉住「合并放在 switch 之前」这个位置。放进 default 分支代码更短，别的用例
// 也照样绿，但维度一旦超时，缺口说明就整个消失了——而那恰恰是最需要它的时刻：
// 读的人正在逐项核对这个维度到底缺了什么，「有一项没查完」和「有两项本平台压根
// 没有」是两件事，必须同时说清。
func TestGapNoteSurvivesTimeout(t *testing.T) {
	res := &model.ScanResult{
		Persistence: make([]model.PersistenceItem, 30),
		Timeouts:    []model.TimedOutPart{{Dimension: model.DimPersistence, Part: "Webshell 扫描", LimitMs: 540000}},
		Unsupported: []model.UnsupportedPart{{Dimension: model.DimPersistence, Part: host.PartRootkit, Reason: "需内核态检测"}},
	}
	got := buildCoverageFor("windows", ScanOptions{}, res)
	p, _ := findCoverage(got, model.DimPersistence)
	if p.Status != model.CoverageTimeout {
		t.Errorf("状态 = %q，应为 %q：本次异常压过永久边界", p.Status, model.CoverageTimeout)
	}
	if !strings.Contains(p.Note, "Webshell 扫描") {
		t.Errorf("超时说明丢了：%s", p.Note)
	}
	if !strings.Contains(p.Note, host.PartRootkit) {
		t.Errorf("超时说明把平台缺口挤掉了：%s", p.Note)
	}
}

// TestGapNoteSkippedWhenDimensionUnsupported 整个维度都没有时，不再逐个片段声明。
//
// 「程序执行痕迹」在 FreeBSD 上整个不支持，此时再说「其中某一项本平台没有」是废话，
// 而废话会稀释真正的缺口声明。
func TestGapNoteSkippedWhenDimensionUnsupported(t *testing.T) {
	res := &model.ScanResult{
		Unsupported: []model.UnsupportedPart{{Dimension: "程序执行痕迹", Part: "执行痕迹", Reason: "Prefetch 是 Windows 专有产物"}},
	}
	got := buildCoverageFor("freebsd", ScanOptions{}, res)
	p, _ := findCoverage(got, "程序执行痕迹")
	if p.Status != model.CoverageUnsupported {
		t.Errorf("状态 = %q，应为 %q", p.Status, model.CoverageUnsupported)
	}
	if strings.Contains(p.Note, "本平台没有以下检查项") {
		t.Errorf("整个维度都不支持了，还在逐个片段说没有：%s", p.Note)
	}
}

// TestGapNoteEmptyWhenNoGaps 没有缺口时不留任何痕迹。
//
// 平台差异是常态，常态不该在报告里占位置——同 timeoutHeadline 对空结果返回空串。
func TestGapNoteEmptyWhenNoGaps(t *testing.T) {
	if got := model.MergeGapNote("原说明", nil); got != "原说明" {
		t.Errorf("无缺口时说明被改动了：%q", got)
	}
	if got := model.MergeGapNote("", nil); got != "" {
		t.Errorf("无缺口、无原说明时凭空多了一段：%q", got)
	}
}
