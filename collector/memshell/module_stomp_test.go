package memshell

import (
	"strings"
	"testing"
)

func TestAnalyzeModuleStomping(t *testing.T) {
	got, score := AnalyzeModuleStomping([]ModuleStompHit{
		{ModulePath: "mapped.dll", BaseAddr: 0x1000, Reason: "MEM_IMAGE RWX"},
		{ModulePath: "modified.dll", BaseAddr: 0x2000, PrivateExecPages: 12, TotalExecPages: 16},
		{ModulePath: "mismatch.dll", Reason: ".text mismatch"},
		{ModulePath: "loader.dll", PrivateExecPages: 2, TotalExecPages: 3},
		{ModulePath: "sparse.dll", PrivateExecPages: 10, TotalExecPages: 100},
		{ModulePath: "invalid.dll", PrivateExecPages: 12, TotalExecPages: 1},
		{Reason: "RWX"},
	})
	if len(got) != 3 || score != 70 || !strings.Contains(got[0], "0x1000") || !strings.Contains(got[1], "12/16") {
		t.Fatalf("got %v score=%d", got, score)
	}
	for _, tc := range []struct {
		hit   ModuleStompHit
		score int
	}{
		{ModuleStompHit{ModulePath: "runtime.dll", Reason: "MEM_IMAGE RWX"}, 25},
		{ModuleStompHit{ModulePath: "runtime.dll", PrivateExecPages: 12, TotalExecPages: 16}, 30},
	} {
		got, score := AnalyzeModuleStomping([]ModuleStompHit{tc.hit})
		if score != tc.score || len(got) != 1 || strings.Contains(got[0], WinStompSignal) {
			t.Fatalf("mapping metadata alone: got %v score=%d", got, score)
		}
	}
	if got, score := AnalyzeModuleStomping(nil); len(got) > 0 || score != 0 {
		t.Fatalf("empty input: %v score=%d", got, score)
	}
}
