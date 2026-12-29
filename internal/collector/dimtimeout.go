package collector

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// 采集片段级超时：让一个卡住的采集不再把整次扫描一起拖死。
//
// 起因是一个能让所有维度白跑的失败模式：文件时间线撞上断连的 NFS/SMB 挂载点、
// 进程采集撞上 D 状态（不可中断睡眠）的进程，系统调用会无限期挂住。在此之前
// 扫描没有任何一层超时，用户唯一的出路是 Ctrl+C，而那一下丢掉的不是卡住的
// 那一个维度，是已经跑完的十几个维度——应急现场最贵的东西是时间，这个失败
// 模式专挑最贵的东西下手。
//
// 「超时」在这里到底是什么意思，必须说清楚，因为它不是字面意思：
//
// Go 没有办法强制中断一个正在运行的 goroutine。这里的超时是「不再等它」，
// 不是「把它杀掉」。被放弃的采集会继续在后台跑到自然结束，期间仍占着文件
// 句柄与 CPU。选这个语义是因为另一条路更糟：为了可中断而给几十个采集函数
// 挨个塞 context，改动面铺满整个 collector 包，而真正能响应 context 的只有
// 那些本来就不会卡住的纯计算部分——卡住的是系统调用，它不看 context。
//
// 所以这套机制的承诺很有限，只有一条：卡住的采集不会阻止其余维度产出结果，
// 也不会阻止这份结果被保存下来。它不承诺回收那个 goroutine 的资源。

const (
	// defaultPartTimeout 单个采集片段的默认上限。
	//
	// 3 分钟是按「应急现场能接受的单点等待」定的，不是按「采集需要多久」定的。
	// 正常机器上没有哪个片段会跑到这个数量级，跑到了基本就是卡住而不是慢。
	defaultPartTimeout = 180 * time.Second

	// slowPartMult 天生慢的片段（整盘文件遍历一类）的倍率。
	// 给它们和其他片段同样的上限，会把正常的慢扫描误判成卡死。
	slowPartMult = 3
)

// TimedOutPart 一个被放弃等待的采集片段。
//
// 进 JSON 是有意的：一份结果必须能自己说明它哪里不完整，而不是依赖当时看着
// 终端的那个人记得。报告导出、离线归档、事后复盘读到的都是这个结构。
type TimedOutPart struct {
	Dimension string `json:"dimension"` // 归属维度，与 coverageDims 的 name 对齐
	Part      string `json:"part"`      // 采集片段名，给人读
	LimitMs   int64  `json:"limitMs"`   // 等到多久放弃的
	// Aborted 区分「卡住超时」与「用户按了 Ctrl+C」。
	//
	// 两者对结果的影响一样（这块没查完），但对读报告的人意味着完全不同的事：
	// 超时说明这台机器上有东西读不动，值得去看看那个挂载点；中断只说明当时
	// 人不想等了，机器本身没有任何问题。混成一种，会让人去排查一个不存在的故障。
	Aborted bool `json:"aborted,omitempty"`
}

// defaultPartTimeoutNs 命令行 -timeout 设定的全局上限（纳秒）。
//
// 做成包级值而不是逐层传参，是因为 -timeout 表达的是「本次运行怎么跑」，不是
// 「这一次扫描怎么跑」：CLI 有十来个入口各自发起扫描，Web 端的扫描则由 HTTP
// 请求触发，根本够不着 flag。逐个接线要改十几处，而漏掉任何一处的后果不是报错，
// 是那条路径悄悄用回默认值——用户明明写了 -timeout 600，某个入口仍在 3 分钟就放弃。
//
// 三态编码：0 = 没设过（用下面的内置默认），负 = 显式关闭超时，正 = 具体值。
// 「没设过」与「关闭」必须分得开，否则 -timeout 0 会被当成没写过。
var defaultPartTimeoutNs atomic.Int64

// SetDefaultPartTimeout 设定全局单片段上限；d <= 0 表示关闭超时（长跑取证场景）。
func SetDefaultPartTimeout(d time.Duration) {
	if d <= 0 {
		d = -1
	}
	defaultPartTimeoutNs.Store(int64(d))
}

// defaultPartLimit 取当前生效的默认上限（0 表示不计时）。
func defaultPartLimit() time.Duration {
	switch v := defaultPartTimeoutNs.Load(); {
	case v < 0:
		return 0
	case v > 0:
		return time.Duration(v)
	default:
		return defaultPartTimeout
	}
}

// timeoutTracker 收集本次扫描中被放弃的采集片段。
type timeoutTracker struct {
	mu    sync.Mutex
	parts []TimedOutPart
	base  time.Duration // 单片段基准上限；<= 0 表示不设超时
}

// newTimeoutTracker 建一个追踪器。base <= 0 表示关闭超时机制。
//
// 保留「关闭」这个档位，是因为确实存在需要长跑的取证场景：对着一块几 TB 的
// 证据盘做全量时间线，十几分钟是正常的，这时超时反而会毁掉采集。默认开启、
// 允许显式关闭，比反过来安全。
func newTimeoutTracker(base time.Duration) *timeoutTracker {
	return &timeoutTracker{base: base}
}

// enabled 报告是否真的在计时。
func (t *timeoutTracker) enabled() bool { return t != nil && t.base > 0 }

func (t *timeoutTracker) record(dim, part string, limit time.Duration, aborted bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.parts = append(t.parts, TimedOutPart{
		Dimension: dim, Part: part, LimitMs: limit.Milliseconds(), Aborted: aborted,
	})
}

// 中断机制：让 Ctrl+C 变成「不再采集，但把已经拿到的东西交出来」，
// 而不是「把已经跑完的十几个维度一起扔掉」。
//
// 用 channel 而不是 atomic.Bool，是因为它要能唤醒 runPart 里那个正在等待的
// select。用布尔标志的话，按下 Ctrl+C 之后还得干等当前片段跑到超时才有反应——
// 而那可能是九分钟。
var (
	abortMu sync.Mutex
	abortCh chan struct{}
)

// resetAbort 每次扫描开始时重置中断状态，让同一进程内的下一次扫描能正常跑完
// （Web 端可以连着扫很多次）。
func resetAbort() {
	abortMu.Lock()
	defer abortMu.Unlock()
	abortCh = make(chan struct{})
}

// AbortScan 请求中止当前扫描：剩余采集片段立即放弃，已采集的部分照常汇总产出。
//
// 调用它不会让 ScanAllWith 提前返回或返回半个结构体——扫描会走完汇总、统计、
// 覆盖清单的全部流程，产出一份标注了「哪些没查」的完整结果。这是与直接杀进程
// 的关键差别：那样丢掉的是全部，这样丢掉的只是没来得及跑的那几项。
func AbortScan() {
	abortMu.Lock()
	defer abortMu.Unlock()
	if abortCh == nil {
		return
	}
	select {
	case <-abortCh: // 已经中断过了，重复调用无害
	default:
		close(abortCh)
	}
}

// abortChan 取当前的中断通道；未开始扫描时为 nil，对 nil 通道的接收会永久阻塞，
// 正好等于「没有中断」，不需要额外分支。
func abortChan() <-chan struct{} {
	abortMu.Lock()
	defer abortMu.Unlock()
	return abortCh
}

// ScanAborted 报告当前扫描是否已被请求中断。
//
// 存在的理由是「中断不是瞬时的」：请求发出后，剩余片段要一个个被跳过，正在跑的
// 那个还得跑到自然结束，之后还有汇总、统计、覆盖清单——大机器上这段能有十几秒。
// CLI 那边这十几秒有一行 stderr 顶着，Web 端却什么都没有，界面必须能自己说出
// 「收到了，正在停」。说不出来的话，用户会认定按钮没反应而去杀进程，
// 而杀进程丢掉的正是中断本来要保住的那份部分结果——功能反而帮了倒忙。
//
// 扫描结束后这里仍返回 true（通道要到下次 resetAbort 才重建），所以调用方须与
// 「是否正在扫描」一起判断，单看它会把上一次的中断读成这一次的。
func ScanAborted() bool {
	select {
	case <-abortChan():
		return true
	default:
		return false
	}
}

// list 返回超时记录的副本。
func (t *timeoutTracker) list() []TimedOutPart {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.parts) == 0 {
		return nil
	}
	out := make([]TimedOutPart, len(t.parts))
	copy(out, t.parts)
	return out
}

// timedOutDims 按维度归拢超时片段名，供覆盖清单使用。
func timedOutDims(parts []TimedOutPart) map[string][]string {
	if len(parts) == 0 {
		return nil
	}
	m := make(map[string][]string, len(parts))
	for _, p := range parts {
		m[p.Dimension] = append(m[p.Dimension], p.Part)
	}
	return m
}

// runPart 执行一个采集片段，超过上限就放弃等待并返回零值。
//
// mult 是相对基准上限的倍率，给天生慢的片段用。
func runPart[T any](tr *timeoutTracker, dim, part string, mult int, fn func() T) T {
	return runPartOf(tr, dim, part, mult, false, fn)
}

// runVitalPart 与 runPart 相同，但不因中断而跳过（超时仍然管它）。
//
// 给「身份类」采集用：主机名、运行环境判定。它们不是排查维度，是这份报告的抬头——
// 哪台机器、什么环境。缺了它们，那些辛苦保住的数据就成了无主证据：一份不知道来自
// 哪台主机的进程列表，在应急现场是不能用的，而这恰恰是中断路径最该保住的东西。
//
// 中断跳过它们也没有任何收益：两项都是毫秒级的本地读取，用户按 Ctrl+C 想省下的是
// 磁盘遍历那几分钟，不是这几毫秒。
func runVitalPart[T any](tr *timeoutTracker, dim, part string, fn func() T) T {
	return runPartOf(tr, dim, part, 1, true, fn)
}

func runPartOf[T any](tr *timeoutTracker, dim, part string, mult int, vital bool, fn func() T) T {
	// nil 通道上的接收永久阻塞，正好等于「这一项不受中断影响」，
	// 省掉下面两处 select 各开一个分支。
	abort := abortChan()
	if vital {
		abort = nil
	}

	// 已经中断了就别再启动新的采集：Ctrl+C 之后还去挂载点上遍历几分钟，
	// 「保全部分结果」就成了空话。
	if tr != nil {
		select {
		case <-abort:
			tr.record(dim, part, 0, true)
			var zero T
			return zero
		default:
		}
	}
	if !tr.enabled() {
		return fn()
	}
	if mult < 1 {
		mult = 1
	}
	limit := tr.base * time.Duration(mult)

	// 缓冲必须是 1。无缓冲的话，超时之后再没有人来接收，那个 goroutine 会永远
	// 卡在发送语句上——本来只是「跑得慢」，被这一下变成了真正的泄漏，而且每次
	// 扫描泄漏一个（Web 端可以连续扫很多次，会累积）。加了缓冲，它跑完就能把
	// 结果丢进去然后正常退出，栈和局部资源照常释放。
	ch := make(chan T, 1)
	go func() { ch <- fn() }()

	timer := time.NewTimer(limit)
	defer timer.Stop()
	start := time.Now()
	select {
	case v := <-ch:
		return v
	case <-timer.C:
		tr.record(dim, part, limit, false)
		setProgress(fmt.Sprintf("%s 已等待 %s 仍未返回，放弃该项并继续…", part, limit))
		var zero T
		return zero
	case <-abort:
		// 中断要能唤醒这里，而不是等当前片段跑到超时——文件遍历的上限是九分钟，
		// 按下 Ctrl+C 之后再等九分钟，跟没做这个功能没区别。
		tr.record(dim, part, time.Since(start), true)
		setProgress("已中断，正在汇总已采集到的部分…")
		var zero T
		return zero
	}
}

// TimeoutHeadline 一句话概括本次有哪些采集没跑完；无超时返回空串。
//
// 导出成方法是为了让 HTML 模板能取到——模板只认导出成员，而这条声明如果只存在于
// JSON 里不出现在页面上，等于没有：读报告的人不会去翻 JSON。
func (r ScanResult) TimeoutHeadline() string { return timeoutHeadline(r.Timeouts) }

// TimeoutScope 超时对结果解读的逐条影响；无超时返回 nil。
func (r ScanResult) TimeoutScope() []string { return timeoutScope(r.Timeouts) }

// timeoutHeadline 一句话概括本次有哪些采集没跑完。
//
// 空结果返回空串而不是「无超时」之类的话：没有超时是常态，常态不需要在报告
// 顶部占一行。声明的分量来自它的稀有。
func timeoutHeadline(parts []TimedOutPart) string {
	if len(parts) == 0 {
		return ""
	}
	dims := timedOutDims(parts)
	names := make([]string, 0, len(dims))
	for d := range dims {
		names = append(names, d)
	}
	sort.Strings(names)
	list := strings.Join(names, "、")

	nAbort := 0
	for _, p := range parts {
		if p.Aborted {
			nAbort++
		}
	}
	switch {
	case nAbort == len(parts):
		return fmt.Sprintf("本次扫描被手动中断，%d 个采集片段未执行，涉及 %d 个维度：%s",
			len(parts), len(dims), list)
	case nAbort == 0:
		return fmt.Sprintf("本次扫描有 %d 个采集片段未在时限内返回，涉及 %d 个维度：%s",
			len(parts), len(dims), list)
	default:
		return fmt.Sprintf("本次扫描有 %d 个采集片段没有完成（%d 个超时，%d 个因中断未执行），涉及 %d 个维度：%s",
			len(parts), len(parts)-nAbort, nAbort, len(dims), list)
	}
}

// timeoutScope 超时对结果解读的影响，逐条说清楚。
//
// 与运行环境声明同一条原则：数字本身不会告诉你它是完整的还是残缺的。
// 「文件时间线 0 条」在跑完时意味着没有可疑文件，在超时后意味着什么都不知道，
// 而这两种情况在界面上长得一模一样。
func timeoutScope(parts []TimedOutPart) []string {
	if len(parts) == 0 {
		return nil
	}
	nAbort, nTimeout := 0, 0
	for _, p := range parts {
		if p.Aborted {
			nAbort++
		} else {
			nTimeout++
		}
	}

	out := []string{
		"以下采集没有完成，它们对应的结果是空的或不完整的。" +
			"这个「空」的含义是「没查完」，不是「没发现」：",
	}
	for _, p := range parts {
		if p.Aborted {
			out = append(out, fmt.Sprintf("%s → %s：因手动中断未执行", p.Dimension, p.Part))
			continue
		}
		out = append(out, fmt.Sprintf("%s → %s：等待 %s 后放弃",
			p.Dimension, p.Part, time.Duration(p.LimitMs)*time.Millisecond))
	}

	// 措辞按成因分开。全是中断时还去说「确认挂载点是否正常」，会把人支去排查
	// 一个根本不存在的故障——机器没问题，只是当时人没等而已。
	if nTimeout > 0 {
		out = append(out,
			"采集卡住最常见的原因是 I/O 挂起：断连的 NFS/SMB 网络挂载点、故障磁盘、"+
				"处于不可中断睡眠（D 状态）的进程。这些在应急现场很常见，不一定意味着有攻击。",
			"补齐办法：用 -timeout 调大上限（单位秒，如 -timeout 600），或用 -skip 排除确实读不动的维度后重扫；"+
				"若某个维度反复超时，建议先确认对应的挂载点/磁盘是否正常，再决定是否把它排除出本次排查范围。",
			"注意：被放弃的采集仍在后台运行直到自然结束（Go 无法强制中断一个 goroutine），"+
				"本进程的内存与句柄占用会偏高，这属于预期行为，不是泄漏征兆。")
	}
	if nAbort > 0 {
		out = append(out,
			"被中断的片段与机器状态无关，只是本次没有等它跑完；需要这些维度时重跑一次即可。")
	}
	return out
}
