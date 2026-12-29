package collector

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScoreWinTaskCoverage(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "valid"), []byte("<Task/>"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "invalid"), []byte("<Task>"), 0600); err != nil {
		t.Fatal(err)
	}
	tracker := NewSourceTracker()
	WithSourceTracker(tracker, func() {
		scope := SourceFor(DimPersistence, "计划任务")
		collectScheduledTasksAt(root, scope)
		collectScheduledTasksAt(filepath.Join(root, "missing"), scope)
	})
	got := tracker.List()
	if len(got) != 2 || got[0].Status != SourceRead || got[0].Count != 2 ||
		!strings.Contains(got[0].Detail, "XML 解析失败 1") || got[1].Status != SourceNotFound {
		t.Fatalf("unexpected task coverage: %#v", got)
	}
}
