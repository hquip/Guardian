package scan

import (
	"runtime"
	"testing"

	"guardian/collector/host"
	"guardian/model"
)

func findCoverage(items []model.CoverageItem, dim string) (model.CoverageItem, bool) {
	for _, it := range items {
		if it.Dimension == dim {
			return it, true
		}
	}
	return model.CoverageItem{}, false
}

// TestCoverageDistinguishesSkipFromUnsupported 守住这份清单存在的全部理由：
// 「查了没发现」「被参数跳过」「本平台没这能力」三种情况必须在报告里长得不一样。
func TestCoverageDistinguishesSkipFromUnsupported(t *testing.T) {
	res := &model.ScanResult{Processes: make([]model.ProcessInfo, 3)}

	got := buildCoverageFor("linux", ScanOptions{SkipNetwork: true}, res)

	proc, ok := findCoverage(got, "进程")
	if !ok || proc.Status != model.CoverageDone || proc.Count != 3 {
		t.Errorf("进程维度 = %+v，期望已执行且计数 3", proc)
	}
	// 被跳过的维度：计数必须归零，否则「跳过了但显示 0 条」和「查了 0 条」又混在一起。
	netw, _ := findCoverage(got, "网络连接")
	if netw.Status != model.CoverageSkipped || netw.Count != 0 || netw.Note == "" {
		t.Errorf("网络连接维度 = %+v，期望已跳过、计数 0、且带原因说明", netw)
	}
	// Linux 的执行痕迹采集独立于 Windows 的 Prefetch/UserAssist。
	exec, _ := findCoverage(got, "程序执行痕迹")
	if exec.Status != model.CoverageDone {
		t.Errorf("Linux 上程序执行痕迹 = %q，期望 %q", exec.Status, model.CoverageDone)
	}
	if exec.Note == "" {
		t.Error("程序执行痕迹维度必须说明各平台的来源")
	}
	// 反过来：完整性校验依赖包管理器基线，Windows 上没有。
	win := buildCoverageFor("windows", ScanOptions{}, res)
	integ, _ := findCoverage(win, "系统命令完整性")
	if integ.Status != model.CoverageUnsupported || integ.Note == "" {
		t.Errorf("Windows 上系统命令完整性 = %+v，期望标为不支持并说明替代途径", integ)
	}
	winExec, _ := findCoverage(win, "程序执行痕迹")
	if winExec.Status != model.CoverageDone {
		t.Errorf("Windows 上程序执行痕迹 = %q，期望已执行", winExec.Status)
	}
}

// TestCoverageUnsupportedBeatsSkip 平台不支持的优先级高于被跳过。
// 报成「已跳过」会让人以为去掉 -skip 参数就能查到，白折腾一轮。
func TestCoverageUnsupportedBeatsSkip(t *testing.T) {
	got := buildCoverageFor("windows", ScanOptions{SkipIntegrity: true}, &model.ScanResult{})
	integ, _ := findCoverage(got, "系统命令完整性")
	if integ.Status != model.CoverageUnsupported {
		t.Errorf("= %q, want %q（不支持应盖过已跳过）", integ.Status, model.CoverageUnsupported)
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
		"进程":     func() int { return len(host.CollectProcesses()) },
		"网络现场快照": func() int { return len(host.CollectNetRecon()) },
	}
	cov := buildCoverageFor(runtime.GOOS, ScanOptions{}, &model.ScanResult{})
	for dim, collect := range mustBeNonEmpty {
		if item, ok := findCoverage(cov, dim); !ok || !item.Ran() {
			t.Errorf("维度表声称 %s 在 %s 上不支持，但它属于必然有数据的维度", dim, runtime.GOOS)
			continue
		}
		if n := collect(); n == 0 {
			t.Errorf("维度表声称 %s 在 %s 上已实现，实际采到 0 条——疑似编译进了空壳", dim, runtime.GOOS)
		}
	}
}

// TestCoverageSkipBeatsTimeout 被跳过的维度不会有超时记录，真出现时以「已跳过」为准。
func TestCoverageSkipBeatsTimeout(t *testing.T) {
	res := &model.ScanResult{Timeouts: []model.TimedOutPart{{Dimension: "网络连接", Part: "网络连接", LimitMs: 1000}}}
	got := buildCoverageFor("linux", ScanOptions{SkipNetwork: true}, res)
	if n, _ := findCoverage(got, "网络连接"); n.Status != model.CoverageSkipped {
		t.Errorf("显式跳过的维度报成了 %q——用户没让它跑，谈不上超时", n.Status)
	}
}
