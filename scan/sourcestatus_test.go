package scan

import (
	"testing"

	"guardian/model"
)

func TestMergeRescanSources(t *testing.T) {
	old := []model.SourceStatus{
		{Dimension: model.DimAccounts, Source: "/etc/shadow", Status: model.SourceNoPermission},
		{Dimension: model.DimWebLog, Source: "/var/log/nginx/access.log", Status: model.SourceHitLimit},
		{Dimension: model.DimFileTimeline, Source: "/tmp", Status: model.SourceRead},
	}
	fresh := []model.SourceStatus{
		{Dimension: model.DimWebLog, Source: "/var/log/nginx/access.log", Status: model.SourceRead, Count: 5},
	}
	got := mergeRescanSources(old, fresh, rescanDims)
	if len(got) != 2 {
		t.Fatalf("mergeRescanSources = %+v，期望保留账号安全 + 新 Web 日志共 2 条", got)
	}
	if got[0].Dimension != model.DimAccounts || got[1].Dimension != model.DimWebLog || got[1].Status != model.SourceRead {
		t.Errorf("mergeRescanSources 结果不对: %+v", got)
	}
	if mergeRescanSources(nil, nil, rescanDims) != nil {
		t.Error("空输入应返回 nil")
	}
}
