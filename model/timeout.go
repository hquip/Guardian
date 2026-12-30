package model

import (
	"fmt"
	"sort"
	"strings"
	"time"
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
