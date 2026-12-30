package shared

import (
	"sync/atomic"

	"guardian/model"
)

// activeSourceTracker 指向当前正在运行的扫描（ScanAllWith / RescanTimelineDims）所持有的追踪器。
var activeSourceTracker atomic.Pointer[model.SourceTracker]

// SourceFor 返回绑定到当前激活扫描的 SourceScope；在扫描外调用时为空操作作用域。
func SourceFor(dim, part string) model.SourceScope {
	return activeSourceTracker.Load().Scope(dim, part)
}

// RecordSource 直接向当前激活的扫描上报一条采集源状态；在扫描外调用为空操作。
func RecordSource(s model.SourceStatus) {
	activeSourceTracker.Load().Record(s)
}

// WithSourceTracker 在 fn 执行期间将 t 绑定为激活追踪器，并在返回时恢复原值。
// 供 ScanAllWith、RescanTimelineDims 及单元测试使用。
func WithSourceTracker(t *model.SourceTracker, fn func()) {
	defer BindSourceTracker(t)()
	fn()
}

// BindSourceTracker 返回一个恢复先前采集源追踪器的函数。
func BindSourceTracker(t *model.SourceTracker) func() {
	prev := activeSourceTracker.Swap(t)
	return func() { activeSourceTracker.Store(prev) }
}
