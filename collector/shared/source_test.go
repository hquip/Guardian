package shared

import (
	"testing"

	"guardian/model"
)

func TestWithSourceTrackerScoping(t *testing.T) {
	// 扫描外调用应为无害空操作。
	SourceFor(model.DimWebLog, "访问日志").NotFound("/var/log/nginx/access.log", "不存在")
	RecordSource(model.SourceStatus{Dimension: model.DimWebLog, Source: "noop", Status: model.SourceRead})

	outer := model.NewSourceTracker()
	inner := model.NewSourceTracker()
	WithSourceTracker(outer, func() {
		SourceFor(model.DimWebLog, "访问日志").Read("/var/log/nginx/access.log", 10, "")
		WithSourceTracker(inner, func() {
			SourceFor(model.DimIntegrity, "包管理器校验").MissingDep("rpm/dpkg", "均未安装")
		})
		SourceFor(model.DimAccounts, "账号").NoPermission("/etc/shadow", "需要 root")
	})

	if len(outer.List()) != 2 {
		t.Fatalf("outer 记录数 = %d，期望 2", len(outer.List()))
	}
	if len(inner.List()) != 1 || inner.List()[0].Status != model.SourceMissingDep {
		t.Fatalf("inner 记录 = %+v，期望 1 条依赖缺失", inner.List())
	}
	if activeSourceTracker.Load() != nil {
		t.Error("WithSourceTracker 退出后应恢复为 nil")
	}
}
