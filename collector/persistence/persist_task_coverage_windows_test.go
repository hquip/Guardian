package persistence

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/collector/shared"
	"guardian/model"
)

func TestScoreWinTaskCoverage(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "valid"), []byte("<Task/>"), 0600); err != nil {
		t.Fatal(err)
	}
	tracker := model.NewSourceTracker()
	shared.WithSourceTracker(tracker, func() {
		scope := shared.SourceFor(model.DimPersistence, "计划任务")
		collectScheduledTasksAt(root, scope)
		if err := os.WriteFile(filepath.Join(root, "invalid"), []byte("<Task>"), 0600); err != nil {
			t.Fatal(err)
		}
		collectScheduledTasksAt(root, scope)
		collectScheduledTasksAt(filepath.Join(root, "missing"), scope)
	})
	got := tracker.List()
	if len(got) != 3 || got[0].Status != model.SourceRead || got[0].Count != 1 ||
		got[1].Status != model.SourceHitLimit || !got[1].Incomplete() || got[1].Count != 1 ||
		!strings.Contains(got[1].Detail, "XML 解析失败 1") || got[2].Status != model.SourceNotFound {
		t.Fatalf("unexpected task coverage: %#v", got)
	}
	if note, gaps := model.MergeSourceGapNote("", got); gaps != 1 || !strings.Contains(note, "XML 解析失败 1") {
		t.Fatalf("unexpected coverage summary (%d gaps): %q", gaps, note)
	}
}
