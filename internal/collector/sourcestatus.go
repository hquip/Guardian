package collector

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// 采集维度名常量，与 coverageDims、platgap.go 及各采集器保持同一份出处。
//
// 导出给新老采集器与上层渲染共用，避免在不同文件里各自手写中文维度名导致拼写漂移——
// 拼错一个字不会编译失败，只会让来源状态挂到一个覆盖清单不认识的维度上。
const (
	DimProcess       = "进程"
	DimMemShell      = "中间件内存马"
	DimNetwork       = "网络连接"
	DimPersistence   = "自启/持久化"
	DimAccounts      = "账号安全"
	DimLogAudit      = "日志审计"
	DimFileTimeline  = "文件时间线"
	DimWebLog        = "Web 访问日志"
	DimCmdHistory    = "命令历史"
	DimIntegrity     = "系统命令完整性"
	DimRules         = "规则引擎"
	DimExecArtifacts = "程序执行痕迹"
	DimNetRecon      = "网络现场快照"
	DimTimeline      = "攻击时间线"
)

// SourceState 单个采集源在本次扫描中的读取状态。
//
// 区分采集源的状态，避免把「没读到」误判成「没有问题」：
//   - SourceRead:         已读（来源存在且已完整读取，无论是否检出可疑项）
//   - SourceNotFound:     未发现（目标路径、服务、进程或工件在本机不存在）
//   - SourceNoPermission: 无权限（权限不足，无法打开、读取或附着该来源）
//   - SourceMissingDep:   依赖缺失（缺少必需的外部命令、运行时或组件）
//   - SourceHitLimit:     触发上限（已读取但触及文件数、行数、字节数或条数上限，结果可能不完整）
//   - SourceUnsupported: 不支持（目标运行时或平台无法提供该来源）
//   - SourceUnavailable: 不可用（已发现来源，但服务或接口无法访问）
type SourceState string

const (
	SourceRead         SourceState = "已读"
	SourceNotFound     SourceState = "未发现"
	SourceNoPermission SourceState = "无权限"
	SourceMissingDep   SourceState = "依赖缺失"
	SourceHitLimit     SourceState = "触发上限"
	SourceUnsupported  SourceState = "不支持"
	SourceUnavailable  SourceState = "不可用"
)

// SourceStatus 单个采集源在本次扫描中的实际读取状态。
//
// 这是 Coverage / Runtime / Timeouts / Unsupported 之后的第五层：
//
//	Coverage    答「哪些维度没查」
//	Runtime     答「查的是哪台机器」
//	Timeouts    答「说好要查的，哪些没查完」
//	Unsupported 答「这个维度里，本平台压根没有的检查项是哪些」
//	这里         答「每个具体来源（文件/命令/进程/通道）到底读没读到、为什么没读完整」
type SourceStatus struct {
	Dimension string      `json:"dimension"`        // 归属维度，与 coverageDims 的 name 对齐
	Part      string      `json:"part,omitempty"`   // 采集片段名（可选，与 scan.go runPart 的 part 对齐）
	Source    string      `json:"source"`           // 具体采集源名称、路径或目标标识
	Status    SourceState `json:"status"`           // 采集源读取状态
	Count     int         `json:"count,omitempty"`  // 本源读取或产出的条目数（可选）
	Detail    string      `json:"detail,omitempty"` // 补充说明：权限原因、缺失依赖、触发的上限或补齐建议
}

// Valid 报告状态值是否属于规范状态。
func (s SourceStatus) Valid() bool {
	switch s.Status {
	case SourceRead, SourceNotFound, SourceNoPermission, SourceMissingDep, SourceHitLimit, SourceUnsupported, SourceUnavailable:
		return true
	default:
		return false
	}
}

// Incomplete 报告该采集源是否存在读取盲区。
//
// 「未发现」不算盲区：目标路径或中间件在这台机器上本来就不存在，与「读不动/没读完」性质不同。
func (s SourceStatus) Incomplete() bool {
	switch s.Status {
	case SourceNoPermission, SourceMissingDep, SourceHitLimit, SourceUnsupported, SourceUnavailable:
		return true
	default:
		return false
	}
}

// SourceTracker 线程安全地收集一次扫描（或单元测试）期间上报的各采集源状态。
type SourceTracker struct {
	mu    sync.Mutex
	items []SourceStatus
}

// NewSourceTracker 创建一个新的采集源状态追踪器。
func NewSourceTracker() *SourceTracker { return &SourceTracker{} }

// Record 记录一条采集源状态。t 为 nil、来源名为空或状态不符合规范时忽略。
func (t *SourceTracker) Record(s SourceStatus) {
	if t == nil || s.Source == "" || !s.Valid() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.items = append(t.items, s)
}

// Read 记录一个已完整读取的采集源。
func (t *SourceTracker) Read(dim, part, source string, count int, detail string) {
	t.Record(SourceStatus{Dimension: dim, Part: part, Source: source, Status: SourceRead, Count: count, Detail: detail})
}

// NotFound 记录一个未发现目标对象/文件的采集源。
func (t *SourceTracker) NotFound(dim, part, source, detail string) {
	t.Record(SourceStatus{Dimension: dim, Part: part, Source: source, Status: SourceNotFound, Detail: detail})
}

// NoPermission 记录一个因权限不足未能读取的采集源。
func (t *SourceTracker) NoPermission(dim, part, source, detail string) {
	t.Record(SourceStatus{Dimension: dim, Part: part, Source: source, Status: SourceNoPermission, Detail: detail})
}

// MissingDep 记录一个因缺少外部命令/运行时/组件而无法执行的采集源。
func (t *SourceTracker) MissingDep(dim, part, source, detail string) {
	t.Record(SourceStatus{Dimension: dim, Part: part, Source: source, Status: SourceMissingDep, Detail: detail})
}

// HitLimit 记录一个触及数量/大小上限的采集源。
func (t *SourceTracker) HitLimit(dim, part, source string, count int, detail string) {
	t.Record(SourceStatus{Dimension: dim, Part: part, Source: source, Status: SourceHitLimit, Count: count, Detail: detail})
}

// Scope 返回绑定了固定维度与片段名的轻量记录器，便于在采集器内连续上报。
func (t *SourceTracker) Scope(dim, part string) SourceScope {
	return SourceScope{tracker: t, dim: dim, part: part}
}

// List 返回已记录状态的副本；无记录时返回 nil。
func (t *SourceTracker) List() []SourceStatus {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.items) == 0 {
		return nil
	}
	out := make([]SourceStatus, len(t.items))
	copy(out, t.items)
	return out
}

// SourceScope 绑定了固定维度与片段名的采集源记录器。
//
// 推荐每个采集器在入口处调用 src := SourceFor(DimX, "片段名") 获取一次，随后在函数体内
// 或子 goroutine 中复用：它捕获的是本次扫描的追踪器指针，即使该片段超时被放弃，
// 后续在后台自然结束时也不会把旧状态写进下一次扫描。
type SourceScope struct {
	tracker *SourceTracker
	dim     string
	part    string
}

func (s SourceScope) Record(source string, status SourceState, count int, detail string) {
	s.tracker.Record(SourceStatus{
		Dimension: s.dim,
		Part:      s.part,
		Source:    source,
		Status:    status,
		Count:     count,
		Detail:    detail,
	})
}

func (s SourceScope) Read(source string, count int, detail string) {
	s.Record(source, SourceRead, count, detail)
}

func (s SourceScope) NotFound(source, detail string) {
	s.Record(source, SourceNotFound, 0, detail)
}

func (s SourceScope) NoPermission(source, detail string) {
	s.Record(source, SourceNoPermission, 0, detail)
}

func (s SourceScope) MissingDep(source, detail string) {
	s.Record(source, SourceMissingDep, 0, detail)
}

func (s SourceScope) HitLimit(source string, count int, detail string) {
	s.Record(source, SourceHitLimit, count, detail)
}

func (s SourceScope) Unavailable(source, detail string) {
	s.Record(source, SourceUnavailable, 0, detail)
}

// RecordFileErr 根据常见文件系统错误自动归类上报（无权限 / 未发现）。
// 若 err 无法归类为二者之一（例如 nil 或其他 I/O 错误），返回 false 且不写入记录。
func (s SourceScope) RecordFileErr(source string, err error, detail string) bool {
	st, ok := ClassifyFileErr(err)
	if !ok {
		return false
	}
	if detail == "" && err != nil {
		detail = err.Error()
	}
	s.Record(source, st, 0, detail)
	return true
}

// ClassifyFileErr 将常见文件/目录访问错误归类为 SourceNoPermission 或 SourceNotFound。
func ClassifyFileErr(err error) (SourceState, bool) {
	if err == nil {
		return "", false
	}
	if errors.Is(err, os.ErrPermission) {
		return SourceNoPermission, true
	}
	if errors.Is(err, os.ErrNotExist) {
		return SourceNotFound, true
	}
	return "", false
}

// activeSourceTracker 指向当前正在运行的扫描（ScanAllWith / RescanTimelineDims）所持有的追踪器。
var activeSourceTracker atomic.Pointer[SourceTracker]

// SourceFor 返回绑定到当前激活扫描的 SourceScope；在扫描外调用时为空操作作用域。
func SourceFor(dim, part string) SourceScope {
	return SourceScope{tracker: activeSourceTracker.Load(), dim: dim, part: part}
}

// RecordSource 直接向当前激活的扫描上报一条采集源状态；在扫描外调用为空操作。
func RecordSource(s SourceStatus) {
	activeSourceTracker.Load().Record(s)
}

// WithSourceTracker 在 fn 执行期间将 t 绑定为激活追踪器，并在返回时恢复原值。
// 供 ScanAllWith、RescanTimelineDims 及单元测试使用。
func WithSourceTracker(t *SourceTracker, fn func()) {
	prev := activeSourceTracker.Swap(t)
	defer activeSourceTracker.Store(prev)
	fn()
}

// IncompleteSources 返回本次扫描中所有未完整读取的采集源。
func (r ScanResult) IncompleteSources() []SourceStatus {
	var out []SourceStatus
	for _, s := range r.Sources {
		if s.Incomplete() {
			out = append(out, s)
		}
	}
	return out
}

// SourcesByDimension 返回属于指定维度的采集源状态列表。
func (r ScanResult) SourcesByDimension(dim string) []SourceStatus {
	var out []SourceStatus
	for _, s := range r.Sources {
		if s.Dimension == dim {
			out = append(out, s)
		}
	}
	return out
}

// SourceHeadline 一句话概括本次扫描有多少采集源未完整读取；无受限来源时返回空串。
func (r ScanResult) SourceHeadline() string {
	return sourceHeadline(r.Sources)
}

func sourceHeadline(sources []SourceStatus) string {
	var nPerm, nDep, nLimit, nUnsupported, nUnavailable int
	dims := map[string]bool{}
	for _, s := range sources {
		if !s.Incomplete() {
			continue
		}
		if s.Dimension != "" {
			dims[s.Dimension] = true
		}
		switch s.Status {
		case SourceNoPermission:
			nPerm++
		case SourceMissingDep:
			nDep++
		case SourceHitLimit:
			nLimit++
		case SourceUnsupported:
			nUnsupported++
		case SourceUnavailable:
			nUnavailable++
		}
	}
	total := nPerm + nDep + nLimit + nUnsupported + nUnavailable
	if total == 0 {
		return ""
	}
	var parts []string
	if nPerm > 0 {
		parts = append(parts, fmt.Sprintf("%d 项无权限", nPerm))
	}
	if nDep > 0 {
		parts = append(parts, fmt.Sprintf("%d 项依赖缺失", nDep))
	}
	if nLimit > 0 {
		parts = append(parts, fmt.Sprintf("%d 项触发上限", nLimit))
	}
	if nUnsupported > 0 {
		parts = append(parts, fmt.Sprintf("%d 项不支持", nUnsupported))
	}
	if nUnavailable > 0 {
		parts = append(parts, fmt.Sprintf("%d 项不可用", nUnavailable))
	}
	names := make([]string, 0, len(dims))
	for d := range dims {
		names = append(names, d)
	}
	sort.Strings(names)
	if len(names) == 0 {
		return fmt.Sprintf("本次扫描有 %d 个采集源未完整读取（%s）", total, strings.Join(parts, "、"))
	}
	return fmt.Sprintf("本次扫描有 %d 个采集源未完整读取（%s），涉及 %d 个维度：%s",
		total, strings.Join(parts, "、"), len(names), strings.Join(names, "、"))
}

// sourcesByDim 按维度归拢采集源状态，供覆盖清单汇总使用。
func sourcesByDim(sources []SourceStatus) map[string][]SourceStatus {
	if len(sources) == 0 {
		return nil
	}
	m := make(map[string][]SourceStatus)
	for _, s := range sources {
		m[s.Dimension] = append(m[s.Dimension], s)
	}
	return m
}

// mergeSourceGapNote 把该维度下未完整读取的采集源摘要并入覆盖清单说明。
//
// 只摘要读取盲区：正常「已读」与「未发现」在明细表里可见，
// 不需要把覆盖清单的 Note 栏撑爆。
func mergeSourceGapNote(base string, sources []SourceStatus) (string, int) {
	var incomplete []SourceStatus
	for _, s := range sources {
		if s.Incomplete() {
			incomplete = append(incomplete, s)
		}
	}
	if len(incomplete) == 0 {
		return base, 0
	}
	var segs []string
	const maxListed = 5
	for i, s := range incomplete {
		if i >= maxListed {
			segs = append(segs, fmt.Sprintf("其余 %d 项见采集源明细", len(incomplete)-maxListed))
			break
		}
		seg := string(s.Status) + "：" + s.Source
		if s.Detail != "" {
			seg += "（" + s.Detail + "）"
		}
		segs = append(segs, seg)
	}
	n := fmt.Sprintf("本维度有 %d 个采集源未完整读取：%s", len(incomplete), strings.Join(segs, "；"))
	if base == "" {
		return n, len(incomplete)
	}
	return n + "。" + base, len(incomplete)
}

// mergeRescanSources 用新一轮快速重采的来源状态替换被重采维度的旧记录，其余维度原样保留。
func mergeRescanSources(old, fresh []SourceStatus, dims []string) []SourceStatus {
	drop := make(map[string]bool, len(dims))
	for _, d := range dims {
		drop[d] = true
	}
	out := make([]SourceStatus, 0, len(old)+len(fresh))
	for _, s := range old {
		if !drop[s.Dimension] {
			out = append(out, s)
		}
	}
	out = append(out, fresh...)
	if len(out) == 0 {
		return nil
	}
	return out
}
