package collector

import (
	"runtime"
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

// TestCoverageDistinguishesSkipFromUnsupported 守住这份清单存在的全部理由：
// 「查了没发现」「被参数跳过」「本平台没这能力」三种情况必须在报告里长得不一样。
func TestCoverageDistinguishesSkipFromUnsupported(t *testing.T) {
	res := &ScanResult{Processes: make([]ProcessInfo, 3)}

	got := buildCoverageFor("linux", ScanOptions{SkipNetwork: true}, res)

	proc, ok := findCoverage(got, "进程")
	if !ok || proc.Status != coverageDone || proc.Count != 3 {
		t.Errorf("进程维度 = %+v，期望已执行且计数 3", proc)
	}
	// 被跳过的维度：计数必须归零，否则「跳过了但显示 0 条」和「查了 0 条」又混在一起。
	netw, _ := findCoverage(got, "网络连接")
	if netw.Status != coverageSkipped || netw.Count != 0 || netw.Note == "" {
		t.Errorf("网络连接维度 = %+v，期望已跳过、计数 0、且带原因说明", netw)
	}
	// Linux 上没有 Prefetch/UserAssist，必须明说不支持，而不是显示「已执行 0 条」。
	exec, _ := findCoverage(got, "程序执行痕迹")
	if exec.Status != coverageNoPlat {
		t.Errorf("Linux 上程序执行痕迹 = %q，期望 %q", exec.Status, coverageNoPlat)
	}
	if exec.Note == "" {
		t.Error("不支持的维度必须给出替代覆盖途径，否则使用者会以为这块完全是盲区")
	}
	// 反过来：完整性校验依赖包管理器基线，Windows 上没有。
	win := buildCoverageFor("windows", ScanOptions{}, res)
	integ, _ := findCoverage(win, "系统命令完整性")
	if integ.Status != coverageNoPlat || integ.Note == "" {
		t.Errorf("Windows 上系统命令完整性 = %+v，期望标为不支持并说明替代途径", integ)
	}
	winExec, _ := findCoverage(win, "程序执行痕迹")
	if winExec.Status != coverageDone {
		t.Errorf("Windows 上程序执行痕迹 = %q，期望已执行", winExec.Status)
	}
}

// TestCoverageUnsupportedBeatsSkip 平台不支持的优先级高于被跳过。
// 报成「已跳过」会让人以为去掉 -skip 参数就能查到，白折腾一轮。
func TestCoverageUnsupportedBeatsSkip(t *testing.T) {
	got := buildCoverageFor("windows", ScanOptions{SkipIntegrity: true}, &ScanResult{})
	integ, _ := findCoverage(got, "系统命令完整性")
	if integ.Status != coverageNoPlat {
		t.Errorf("= %q, want %q（不支持应盖过已跳过）", integ.Status, coverageNoPlat)
	}
}

func TestCoverageCoversEveryDimension(t *testing.T) {
	got := buildCoverageFor("linux", ScanOptions{}, &ScanResult{})
	if len(got) != len(coverageDims) {
		t.Fatalf("清单 %d 项，维度表 %d 项", len(got), len(coverageDims))
	}
	for _, it := range got {
		if it.Dimension == "" || it.Status == "" {
			t.Errorf("维度名或状态为空: %+v", it)
		}
	}
	if buildCoverageFor("linux", ScanOptions{}, nil) != nil {
		t.Error("传入 nil 结果时应返回 nil，不应构造出一份声称查过什么的清单")
	}
}

// TestCoverageClaimsMatchImplementation 把维度表与实际编译进来的实现钉在一起。
//
// 只抽查那些「机器在运行就必然非空」的维度：进程一定有、监听端口一定有。
// 完整性校验、规则命中在干净机器上合法地为 0，不能拿来做断言。
// 这条测试防的是本轮修的那类 bug——维度表声称支持，实际编译进去的是 return nil 空壳。
func TestCoverageClaimsMatchImplementation(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skipf("%s 非主要支持平台", runtime.GOOS)
	}
	mustBeNonEmpty := map[string]func() int{
		"进程":     func() int { return len(CollectProcesses()) },
		"网络现场快照": func() int { return len(CollectNetRecon()) },
	}
	for dim, collect := range mustBeNonEmpty {
		var d coverageDim
		for _, cd := range coverageDims {
			if cd.name == dim {
				d = cd
			}
		}
		if !d.supportedOn(runtime.GOOS) {
			t.Errorf("维度表声称 %s 在 %s 上不支持，但它属于必然有数据的维度", dim, runtime.GOOS)
			continue
		}
		if n := collect(); n == 0 {
			t.Errorf("维度表声称 %s 在 %s 上已实现，实际采到 0 条——疑似编译进了空壳", dim, runtime.GOOS)
		}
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
	got := buildCoverageFor("linux", ScanOptions{}, res)

	ft, ok := findCoverage(got, "文件时间线")
	if !ok || ft.Status != coverageTimeout {
		t.Errorf("超时的文件时间线状态 = %q，应为 %q", ft.Status, coverageTimeout)
	}
	// Ran() 是三处渲染代码共用的判断，超时必须算「没跑完」。
	if ft.Ran() {
		t.Error("超时的维度 Ran() 返回真——界面上会把它算进「已执行」")
	}

	p, _ := findCoverage(got, "自启/持久化")
	if p.Status != coverageTimeout {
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
	if acct, _ := findCoverage(got, "账号安全"); acct.Status != coverageDone {
		t.Errorf("无关维度被带累成了 %q", acct.Status)
	}
}

// TestCoverageSkipBeatsTimeout 被跳过的维度不会有超时记录，真出现时以「已跳过」为准。
func TestCoverageSkipBeatsTimeout(t *testing.T) {
	res := &ScanResult{Timeouts: []TimedOutPart{{Dimension: "网络连接", Part: "网络连接", LimitMs: 1000}}}
	got := buildCoverageFor("linux", ScanOptions{SkipNetwork: true}, res)
	if n, _ := findCoverage(got, "网络连接"); n.Status != coverageSkipped {
		t.Errorf("显式跳过的维度报成了 %q——用户没让它跑，谈不上超时", n.Status)
	}
}
