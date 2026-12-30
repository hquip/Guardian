package collector

import "testing"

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
