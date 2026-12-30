package shared

import "sync"

var (
	abortMu sync.Mutex
	abortCh chan struct{}
)

// ResetAbort 每次扫描开始时重置中断状态，让同一进程内的下一次扫描能正常跑完
// （Web 端可以连着扫很多次）。
func ResetAbort() {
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

// AbortChan 取当前的中断通道；未开始扫描时为 nil，对 nil 通道的接收会永久阻塞，
// 正好等于「没有中断」，不需要额外分支。
func AbortChan() <-chan struct{} {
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
// 扫描结束后这里仍返回 true（通道要到下次 ResetAbort 才重建），所以调用方须与
// 「是否正在扫描」一起判断，单看它会把上一次的中断读成这一次的。
func ScanAborted() bool {
	select {
	case <-AbortChan():
		return true
	default:
		return false
	}
}
