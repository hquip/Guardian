package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/model"
)

func TestSaveOTBaselineRequiresCompleteCollection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		source  model.SourceStatus
		part    model.TimedOutPart
		aborted bool
		wantErr string
	}{
		{name: "complete"},
		{name: "unrelated timeout", part: model.TimedOutPart{Dimension: model.DimNetwork}},
		{name: "OT timeout", part: model.TimedOutPart{Dimension: model.DimIndustrial}, wantErr: "超时"},
		{name: "aborted scan", aborted: true, wantErr: "中断"},
		{name: "aborted part", part: model.TimedOutPart{Dimension: model.DimNetwork, Aborted: true}, wantErr: "中断"},
		{name: "permission denied", source: model.SourceStatus{Dimension: model.DimIndustrial, Status: model.SourceNoPermission}, wantErr: "无权限"},
		{name: "unreadable source", source: model.SourceStatus{Dimension: model.DimIndustrial, Status: model.SourceUnavailable}, wantErr: "不可用"},
		{name: "missing requested source", source: model.SourceStatus{Dimension: model.DimIndustrial, Status: model.SourceNotFound}, wantErr: "未发现"},
		{name: "truncated source", source: model.SourceStatus{Dimension: model.DimIndustrial, Status: model.SourceHitLimit}, wantErr: "触发上限"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "baseline.json")
			res := model.ScanResult{
				Timeouts: []model.TimedOutPart{tc.part},
				Sources:  []model.SourceStatus{tc.source},
				Industrial: &model.IndustrialInfo{ProjectFiles: []model.OTProjectFile{{
					Path: filepath.Join(dir, "sample.st"), SHA256: strings.Repeat("a", 64),
				}}},
			}
			err := saveOTBaseline(path, res, tc.aborted)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(path)
				if err != nil || !strings.Contains(string(data), res.Industrial.ProjectFiles[0].SHA256) {
					t.Fatalf("saved baseline = %q, read error = %v", data, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("save error = %v, want %q", err, tc.wantErr)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("incomplete baseline must not be written: stat error = %v", err)
			}
		})
	}
}
