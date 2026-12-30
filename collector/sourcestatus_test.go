package collector

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
)

func TestSourceStateValidityAndIncomplete(t *testing.T) {
	cases := []struct {
		state      SourceState
		valid      bool
		incomplete bool
	}{
		{SourceRead, true, false},
		{SourceNotFound, true, false},
		{SourceNoPermission, true, true},
		{SourceMissingDep, true, true},
		{SourceHitLimit, true, true},
		{"", false, false},
		{"自定义未知状态", false, false},
	}
	for _, tc := range cases {
		s := SourceStatus{Dimension: DimLogAudit, Source: "test", Status: tc.state}
		if got := s.Valid(); got != tc.valid {
			t.Errorf("state %q Valid() = %v, want %v", tc.state, got, tc.valid)
		}
		if got := s.Incomplete(); got != tc.incomplete {
			t.Errorf("state %q Incomplete() = %v, want %v", tc.state, got, tc.incomplete)
		}
	}
}

func TestDimConstantsMatchCoverageDims(t *testing.T) {
	want := map[string]bool{
		DimProcess:       true,
		DimMemShell:      true,
		DimNetwork:       true,
		DimPersistence:   true,
		DimAccounts:      true,
		DimLogAudit:      true,
		DimFileTimeline:  true,
		DimWebLog:        true,
		DimCmdHistory:    true,
		DimIntegrity:     true,
		DimRules:         true,
		DimExecArtifacts: true,
		DimNetRecon:      true,
		DimTimeline:      true,
	}
	if len(want) != len(coverageDims) {
		t.Fatalf("Dim* 常量数 %d != coverageDims 数 %d", len(want), len(coverageDims))
	}
	for _, d := range coverageDims {
		if !want[d.name] {
			t.Errorf("coverageDims 含未导出 Dim* 常量的维度 %q", d.name)
		}
	}
}

func TestSourceTrackerAndScopeConcurrency(t *testing.T) {
	tr := NewSourceTracker()
	scope := tr.Scope(DimMemShell, "中间件内存马扫描")

	// 无效记录应被静默忽略，避免污染 JSON 输出。
	tr.Record(SourceStatus{Dimension: DimMemShell, Source: "", Status: SourceRead})
	tr.Record(SourceStatus{Dimension: DimMemShell, Source: "x", Status: "非法"})
	var nilTracker *SourceTracker
	nilTracker.Read(DimMemShell, "p", "s", 1, "d")
	if nilTracker.List() != nil {
		t.Error("nil tracker List() 应为 nil")
	}

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			scope.Read(fmt.Sprintf("proc-%d", i), i, "ok")
		}(i)
	}
	wg.Wait()

	list := tr.List()
	if len(list) != 20 {
		t.Fatalf("并发写入后条目数 = %d，期望 20", len(list))
	}
	// List 返回的是副本，外部修改不影响内部状态。
	list[0].Source = "mutated"
	if tr.List()[0].Source == "mutated" {
		t.Error("List() 应返回副本而不是暴露底层切片")
	}
}

func TestWithSourceTrackerScoping(t *testing.T) {
	// 扫描外调用应为无害空操作。
	SourceFor(DimWebLog, "访问日志").NotFound("/var/log/nginx/access.log", "不存在")
	RecordSource(SourceStatus{Dimension: DimWebLog, Source: "noop", Status: SourceRead})

	outer := NewSourceTracker()
	inner := NewSourceTracker()
	WithSourceTracker(outer, func() {
		SourceFor(DimWebLog, "访问日志").Read("/var/log/nginx/access.log", 10, "")
		WithSourceTracker(inner, func() {
			SourceFor(DimIntegrity, "包管理器校验").MissingDep("rpm/dpkg", "均未安装")
		})
		SourceFor(DimAccounts, "账号").NoPermission("/etc/shadow", "需要 root")
	})

	if len(outer.List()) != 2 {
		t.Fatalf("outer 记录数 = %d，期望 2", len(outer.List()))
	}
	if len(inner.List()) != 1 || inner.List()[0].Status != SourceMissingDep {
		t.Fatalf("inner 记录 = %+v，期望 1 条依赖缺失", inner.List())
	}
	if activeSourceTracker.Load() != nil {
		t.Error("WithSourceTracker 退出后应恢复为 nil")
	}
}

func TestClassifyFileErrAndRecordFileErr(t *testing.T) {
	if st, ok := ClassifyFileErr(fmt.Errorf("open /etc/shadow: %w", os.ErrPermission)); !ok || st != SourceNoPermission {
		t.Errorf("ErrPermission 归类 = (%q, %v)，期望 (%q, true)", st, ok, SourceNoPermission)
	}
	if st, ok := ClassifyFileErr(fmt.Errorf("stat /var/www: %w", os.ErrNotExist)); !ok || st != SourceNotFound {
		t.Errorf("ErrNotExist 归类 = (%q, %v)，期望 (%q, true)", st, ok, SourceNotFound)
	}
	if _, ok := ClassifyFileErr(errors.New("i/o timeout")); ok {
		t.Error("普通错误不应被误归类为文件权限/不存在")
	}
	if _, ok := ClassifyFileErr(nil); ok {
		t.Error("nil 不应被归类")
	}

	tr := NewSourceTracker()
	scope := tr.Scope(DimAccounts, "账号与登录")
	if !scope.RecordFileErr("/etc/shadow", os.ErrPermission, "需要 root 读取口令哈希") {
		t.Error("RecordFileErr(ErrPermission) 应返回 true")
	}
	if scope.RecordFileErr("/etc/passwd", errors.New("other"), "") {
		t.Error("RecordFileErr(普通错误) 应返回 false")
	}
	got := tr.List()
	if len(got) != 1 || got[0].Status != SourceNoPermission || got[0].Detail != "需要 root 读取口令哈希" {
		t.Errorf("RecordFileErr 结果 = %+v", got)
	}
}

func TestCoverageIntegratesSourceStatus(t *testing.T) {
	res := &ScanResult{
		Sources: []SourceStatus{
			{Dimension: DimMemShell, Part: "中间件内存马扫描", Source: "java(pid=101)", Status: SourceNoPermission, Detail: "无权限打开 /proc/101/mem"},
			{Dimension: DimMemShell, Part: "中间件内存马扫描", Source: "JVM attach", Status: SourceMissingDep, Detail: "未找到 JDK tools.jar"},
			{Dimension: DimWebLog, Part: "访问日志分析", Source: "/var/log/nginx/access.log", Status: SourceRead, Count: 42},
			{Dimension: DimFileTimeline, Part: "文件遍历", Source: "/var/www", Status: SourceHitLimit, Count: 80000, Detail: "达到单目录上限 80000 文件"},
			{Dimension: DimNetwork, Part: "网络连接", Source: "net.Connections", Status: SourceNoPermission, Detail: "被跳过时不该污染"},
		},
	}

	cov := buildCoverageFor("linux", ScanOptions{SkipNetwork: true}, res)

	ms, ok := findCoverage(cov, DimMemShell)
	if !ok || ms.Status != coverageDone {
		t.Fatalf("中间件内存马覆盖项 = %+v", ms)
	}
	if ms.SourceIssues != 2 {
		t.Errorf("中间件内存马 SourceIssues = %d，期望 2", ms.SourceIssues)
	}
	for _, want := range []string{"无权限", "java(pid=101)", "依赖缺失", "JVM attach"} {
		if !strings.Contains(ms.Note, want) {
			t.Errorf("中间件内存马 Note 缺少 %q: %s", want, ms.Note)
		}
	}

	wl, _ := findCoverage(cov, DimWebLog)
	if wl.SourceIssues != 0 || strings.Contains(wl.Note, "未完整读取") {
		t.Errorf("全部已读的维度不应有 SourceIssues 或盲区提示: %+v", wl)
	}

	ft, _ := findCoverage(cov, DimFileTimeline)
	if ft.SourceIssues != 1 || !strings.Contains(ft.Note, "触发上限") {
		t.Errorf("触发上限的维度应记录 SourceIssues=1 与说明: %+v", ft)
	}

	netw, _ := findCoverage(cov, DimNetwork)
	if netw.Status != coverageSkipped || netw.SourceIssues != 0 {
		t.Errorf("已跳过维度不应带 SourceIssues: %+v", netw)
	}
}

func TestScanResultSourceHelpersAndJSON(t *testing.T) {
	res := ScanResult{
		Sources: []SourceStatus{
			{Dimension: DimAccounts, Source: "/etc/passwd", Status: SourceRead, Count: 12},
			{Dimension: DimAccounts, Source: "/etc/shadow", Status: SourceNoPermission, Detail: "需 root"},
			{Dimension: DimIntegrity, Source: "rpm/dpkg", Status: SourceMissingDep, Detail: "均不可用"},
			{Dimension: DimLogAudit, Source: "事件日志", Status: SourceHitLimit, Count: 500, Detail: "截断"},
			{Dimension: DimWebLog, Source: "常见 Web 日志", Status: SourceNotFound},
		},
	}

	if inc := res.IncompleteSources(); len(inc) != 3 {
		t.Fatalf("IncompleteSources = %d，期望 3", len(inc))
	}
	if byDim := res.SourcesByDimension(DimAccounts); len(byDim) != 2 {
		t.Fatalf("SourcesByDimension(账号安全) = %d，期望 2", len(byDim))
	}
	h := res.SourceHeadline()
	for _, want := range []string{"3 个采集源未完整读取", "1 项无权限", "1 项依赖缺失", "1 项触发上限"} {
		if !strings.Contains(h, want) {
			t.Errorf("SourceHeadline 缺少 %q: %s", want, h)
		}
	}

	// 全部已读或未发现时，Headline 为空串（常态不挂警示）。
	clean := ScanResult{Sources: []SourceStatus{
		{Dimension: DimAccounts, Source: "/etc/passwd", Status: SourceRead, Count: 5},
		{Dimension: DimWebLog, Source: "access.log", Status: SourceNotFound},
	}}
	if clean.SourceHeadline() != "" {
		t.Errorf("无受限来源时 SourceHeadline 应为空，实际 %q", clean.SourceHeadline())
	}

	// JSON 序列化往返。
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("json.Marshal 失败: %v", err)
	}
	var decoded ScanResult
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal 失败: %v", err)
	}
	if len(decoded.Sources) != len(res.Sources) || decoded.Sources[1].Status != SourceNoPermission {
		t.Errorf("JSON 往返失真: %+v", decoded.Sources)
	}
}

func TestMergeRescanSources(t *testing.T) {
	old := []SourceStatus{
		{Dimension: DimAccounts, Source: "/etc/shadow", Status: SourceNoPermission},
		{Dimension: DimWebLog, Source: "/var/log/nginx/access.log", Status: SourceHitLimit},
		{Dimension: DimFileTimeline, Source: "/tmp", Status: SourceRead},
	}
	fresh := []SourceStatus{
		{Dimension: DimWebLog, Source: "/var/log/nginx/access.log", Status: SourceRead, Count: 5},
	}
	got := mergeRescanSources(old, fresh, rescanDims)
	if len(got) != 2 {
		t.Fatalf("mergeRescanSources = %+v，期望保留账号安全 + 新 Web 日志共 2 条", got)
	}
	if got[0].Dimension != DimAccounts || got[1].Dimension != DimWebLog || got[1].Status != SourceRead {
		t.Errorf("mergeRescanSources 结果不对: %+v", got)
	}
	if mergeRescanSources(nil, nil, rescanDims) != nil {
		t.Error("空输入应返回 nil")
	}
}
