package collector

import (
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRunPartNormalReturn(t *testing.T) {
	tr := newTimeoutTracker(5 * time.Second)
	got := runPart(tr, "进程", "采集进程", 1, func() []int { return []int{1, 2, 3} })
	if len(got) != 3 {
		t.Errorf("正常返回被改动了：%v", got)
	}
	if len(tr.list()) != 0 {
		t.Errorf("没有超时却记了一笔：%v", tr.list())
	}
}

func TestRunPartTimeoutReturnsZero(t *testing.T) {
	tr := newTimeoutTracker(40 * time.Millisecond)
	start := time.Now()
	got := runPart(tr, "文件时间线", "遍历磁盘", 1, func() []int {
		time.Sleep(2 * time.Second)
		return []int{1, 2, 3}
	})
	elapsed := time.Since(start)

	if got != nil {
		t.Errorf("超时却返回了结果 %v——半截结果比没有结果更危险", got)
	}
	// 不能傻等到 fn 自己结束，那样超时就没有意义了。
	if elapsed > time.Second {
		t.Errorf("等了 %s 才放弃，超时没有真正生效", elapsed)
	}
	parts := tr.list()
	if len(parts) != 1 {
		t.Fatalf("超时记录数 = %d，应为 1：%v", len(parts), parts)
	}
	if parts[0].Dimension != "文件时间线" || parts[0].Part != "遍历磁盘" {
		t.Errorf("记录内容不对：%+v", parts[0])
	}
	if parts[0].LimitMs != 40 {
		t.Errorf("记录的上限 = %d ms，应为 40", parts[0].LimitMs)
	}
}

// TestRunPartAbandonedGoroutineExits 被放弃的 goroutine 必须能自己退出。
//
// 这一条钉的是 runPart 里那个容量为 1 的 channel。把缓冲去掉，代码照样编译、
// 上面两个测试照样绿，只有这里会红：超时之后再没有人接收，goroutine 会永远
// 卡在发送语句上。那样一来「跑得慢」就被这个机制本身升级成了真泄漏——每次
// 扫描漏一个，而 Web 端可以连续扫上几十次。
//
// 引入超时是为了让扫描更稳，如果它自己成了泄漏源，就是净负收益。
func TestRunPartAbandonedGoroutineExits(t *testing.T) {
	const n = 30
	before := runtime.NumGoroutine()
	tr := newTimeoutTracker(20 * time.Millisecond)
	for i := 0; i < n; i++ {
		runPart(tr, "测试", "慢采集", 1, func() []byte {
			time.Sleep(80 * time.Millisecond)
			return []byte("done")
		})
	}
	if len(tr.list()) != n {
		t.Fatalf("只记到 %d 次超时，应为 %d", len(tr.list()), n)
	}

	// 给被放弃的 goroutine 留出跑完并退出的时间。无缓冲时它们一个都退不出来，
	// 数量会稳定停在 before+n 附近，远超这里的噪声阈值。
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before+5 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("被放弃的 %d 个 goroutine 没有退出（当前 %d，起始 %d）——"+
		"runPart 里那个 channel 的缓冲是不是被去掉了？", n, runtime.NumGoroutine(), before)
}

func TestRunPartDisabled(t *testing.T) {
	// base <= 0 表示关掉超时：确有需要长跑的取证场景（几 TB 证据盘的全量时间线），
	// 这时超时反而会毁掉采集。
	tr := newTimeoutTracker(0)
	got := runPart(tr, "文件时间线", "遍历磁盘", 1, func() []int {
		time.Sleep(60 * time.Millisecond)
		return []int{7}
	})
	if len(got) != 1 {
		t.Errorf("关闭超时后仍然放弃了采集：%v", got)
	}
	if len(tr.list()) != 0 {
		t.Errorf("关闭超时后仍记了超时：%v", tr.list())
	}
	// nil 追踪器同样要能用，否则每个调用点都得先判空。
	if got := runPart(nil, "x", "y", 1, func() int { return 42 }); got != 42 {
		t.Errorf("nil 追踪器下返回 %v", got)
	}
}

func TestRunPartSlowMultiplier(t *testing.T) {
	tr := newTimeoutTracker(30 * time.Millisecond)
	start := time.Now()
	runPart(tr, "文件时间线", "遍历磁盘", 3, func() []int {
		time.Sleep(2 * time.Second)
		return nil
	})
	// 倍率必须真的放宽等待，否则天生慢的采集会被当成卡死整片砍掉。
	if elapsed := time.Since(start); elapsed < 60*time.Millisecond {
		t.Errorf("只等了 %s 就放弃，3 倍率没有生效", elapsed)
	}
	if p := tr.list(); len(p) != 1 || p[0].LimitMs != 90 {
		t.Errorf("记录的上限没有反映倍率：%+v", p)
	}
}

func TestTimeoutTrackerConcurrent(t *testing.T) {
	// 采集片段本身是顺序调用的，但被放弃的 goroutine 会与后续片段并行存活，
	// -race 下跑这一条能挡住往 tracker 里加无锁字段的改动。
	tr := newTimeoutTracker(10 * time.Millisecond)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runPart(tr, "并发", "片段", 1, func() int {
				time.Sleep(50 * time.Millisecond)
				return 1
			})
		}()
	}
	wg.Wait()
	if len(tr.list()) != 20 {
		t.Errorf("并发记录丢失：%d/20", len(tr.list()))
	}
}

func TestTimeoutHeadlineAndScope(t *testing.T) {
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

func TestAbortSkipsRemainingParts(t *testing.T) {
	resetAbort()
	defer resetAbort()
	tr := newTimeoutTracker(5 * time.Second)

	if got := runPart(tr, "进程", "进程列表", 1, func() []int { return []int{1} }); len(got) != 1 {
		t.Fatalf("中断前的采集就不正常：%v", got)
	}

	AbortScan()

	start := time.Now()
	got := runPart(tr, "文件时间线", "文件遍历", 1, func() []int {
		time.Sleep(3 * time.Second)
		return []int{1, 2, 3}
	})
	if got != nil {
		t.Errorf("中断后仍然采集了：%v", got)
	}
	// 中断之后还去挂载点上遍历几分钟，「保全部分结果」就成了空话。
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Errorf("中断后又等了 %s 才放弃", elapsed)
	}

	parts := tr.list()
	if len(parts) != 1 {
		t.Fatalf("中断记录数 = %d，应为 1：%+v", len(parts), parts)
	}
	// 中断与超时必须分得开：超时说明这台机器上有东西读不动，值得去看那个挂载点；
	// 中断只说明当时人不想等了，机器本身没问题。混成一种会让人排查不存在的故障。
	if !parts[0].Aborted {
		t.Error("因中断跳过的片段被记成了超时——读报告的人会去查一个根本不存在的 I/O 故障")
	}
	if !reasonContains(timeoutScope(parts), "与机器状态无关") {
		t.Errorf("中断说明里没有把「机器没问题」讲清楚：%v", timeoutScope(parts))
	}
	if h := timeoutHeadline(parts); !strings.Contains(h, "手动中断") {
		t.Errorf("概括没有点明是中断而非超时：%s", h)
	}
}

// TestAbortWakesWaitingPart 中断必须能唤醒正在等待中的采集。
//
// 这一条钉的是「用 channel 而不是 atomic.Bool」这个决策。用布尔标志的话代码更短、
// 上面那个测试照样绿，但按下 Ctrl+C 之后要干等当前片段跑到超时才有反应——文件
// 遍历的上限是九分钟。等九分钟的中断，跟没有中断没区别。
func TestAbortWakesWaitingPart(t *testing.T) {
	resetAbort()
	defer resetAbort()
	tr := newTimeoutTracker(30 * time.Second) // 上限远大于测试容忍度

	go func() {
		time.Sleep(80 * time.Millisecond)
		AbortScan()
	}()

	start := time.Now()
	got := runPart(tr, "文件时间线", "文件遍历", 1, func() []int {
		time.Sleep(20 * time.Second)
		return []int{1}
	})
	elapsed := time.Since(start)

	if got != nil {
		t.Errorf("中断后返回了结果：%v", got)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("中断没有唤醒正在等待的采集，白等了 %s——中断状态是不是改成布尔标志了？", elapsed)
	}
	if p := tr.list(); len(p) != 1 || !p[0].Aborted {
		t.Errorf("中断记录不对：%+v", p)
	}
}

// TestAbortResetPerScan 上一次扫描的中断状态不能带进下一次。
//
// Web 端可以连着扫很多次。漏掉重置的话，用户中断过一次之后，后面每一次扫描都会
// 立刻「全部片段因中断未执行」——而且每次都产出一份格式完好、内容全空的报告。
func TestAbortResetPerScan(t *testing.T) {
	resetAbort()
	AbortScan()
	resetAbort() // 模拟下一次 ScanAllWith 开头的重置

	tr := newTimeoutTracker(5 * time.Second)
	got := runPart(tr, "进程", "进程列表", 1, func() []int { return []int{1, 2} })
	if len(got) != 2 {
		t.Errorf("重置后仍被上一次的中断影响：%v", got)
	}
	if len(tr.list()) != 0 {
		t.Errorf("重置后仍记了中断：%+v", tr.list())
	}
}

// TestDefaultPartTimeoutOverride -timeout 设定的全局上限要能被各扫描入口继承。
//
// 钉的是 ScanOptions.partTimeout() 的 0 分支。Web 端那两处扫描只填了 TimelineDays，
// PartTimeout 是零值——如果零值走的是写死的 180 秒而不是全局设定，用户在命令行上
// 写的 -timeout 600 对 Web 端的扫描静默失效，而且失效方式毫无征兆：扫描照跑，只是
// 在 3 分钟处放弃，报告里还会一本正经地声明「已等待 3m0s 后放弃」。
func TestDefaultPartTimeoutOverride(t *testing.T) {
	defer defaultPartTimeoutNs.Store(0) // 包级状态，别漏给同包其他用例

	// 没设过：用内置默认。
	defaultPartTimeoutNs.Store(0)
	if got := (ScanOptions{}).partTimeout(); got != defaultPartTimeout {
		t.Errorf("未设定时 = %s，应为内置默认 %s", got, defaultPartTimeout)
	}

	SetDefaultPartTimeout(600 * time.Second)
	// Web 端的调用长这样：只填 TimelineDays，PartTimeout 留零值。
	if got := (ScanOptions{TimelineDays: 30}).partTimeout(); got != 600*time.Second {
		t.Errorf("零值字段没有继承全局设定：%s", got)
	}
	// 显式指定的字段优先级高于全局，否则测试与特殊调用方没法单独控制。
	if got := (ScanOptions{PartTimeout: 5 * time.Second}).partTimeout(); got != 5*time.Second {
		t.Errorf("显式字段被全局设定盖掉了：%s", got)
	}
	// 字段传负数仍然表示关闭，不受全局影响。
	if got := (ScanOptions{PartTimeout: -1}).partTimeout(); got != 0 {
		t.Errorf("字段级关闭失效：%s", got)
	}

	// -timeout 0 表示不限时。这一档必须与「没设过」分开：混成一种的话，
	// 用户显式要求的长跑取证会被悄悄改回 3 分钟。
	SetDefaultPartTimeout(0)
	if got := (ScanOptions{}).partTimeout(); got != 0 {
		t.Errorf("-timeout 0 没有关闭超时：%s", got)
	}
	if got := (ScanOptions{TimelineDays: 30}).partTimeout(); got != 0 {
		t.Errorf("-timeout 0 对 Web 端调用没生效：%s", got)
	}
}

// TestVitalPartSurvivesAbort 身份类采集不能被中断跳过。
//
// 这一条是从实机上抓回来的：按下 Ctrl+C 之后，报告保住了 68 条进程、75 条连接、
// 138 条自启项——但 host.hostname 是空的，因为「主机基础信息」也走了普通 runPart。
// 一份不知道来自哪台机器的进程列表，在应急现场是无主证据，等于没抢救。
//
// 中断跳过它也省不下什么：这是毫秒级的本地读取，用户想省的是磁盘遍历那几分钟。
func TestVitalPartSurvivesAbort(t *testing.T) {
	resetAbort()
	defer resetAbort()
	tr := newTimeoutTracker(5 * time.Second)
	AbortScan()

	// 普通片段照常被跳过。
	if got := runPart(tr, "文件时间线", "文件遍历", 1, func() string { return "x" }); got != "" {
		t.Errorf("中断后普通片段仍在采集：%q", got)
	}
	// 身份类片段必须照跑。
	if got := runVitalPart(tr, dimHost, "主机基础信息", func() string { return "srv-01" }); got != "srv-01" {
		t.Errorf("中断把主机信息一起跳过了，报告将不知道自己来自哪台机器：%q", got)
	}
	if got := runVitalPart(tr, dimRuntime, "运行环境判定", func() string { return "物理机" }); got != "物理机" {
		t.Errorf("中断把运行环境判定跳过了：%q", got)
	}
	// 跑完了就不该出现在「没查完」清单里，否则报告会声明一件没发生的事。
	for _, p := range tr.list() {
		if p.Dimension == dimHost || p.Dimension == dimRuntime {
			t.Errorf("身份类片段跑完了却被记成未完成：%+v", p)
		}
	}
}

// TestVitalPartStillTimesOut 身份类采集豁免的只是中断，不是超时。
//
// host.Info() 在故障虚拟机上确实可能卡在读 /proc。豁免中断是因为中断跳过它没有
// 收益，不是因为它不会卡——两件事分开，否则一台卡住的机器会把整次扫描重新拖死，
// 而这正是这套机制最初要解决的问题。
func TestVitalPartStillTimesOut(t *testing.T) {
	resetAbort()
	defer resetAbort()
	tr := newTimeoutTracker(40 * time.Millisecond)

	start := time.Now()
	got := runVitalPart(tr, dimHost, "主机基础信息", func() string {
		time.Sleep(2 * time.Second)
		return "srv-01"
	})
	if got != "" {
		t.Errorf("身份类片段没有受超时约束：%q", got)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("等了 %s 才放弃，超时对身份类片段失效了", elapsed)
	}
	if p := tr.list(); len(p) != 1 || p[0].Aborted {
		t.Errorf("超时记录不对（不该标成中断）：%+v", p)
	}
}
