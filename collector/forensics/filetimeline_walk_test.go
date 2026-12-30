package forensics

import (
	"os"
	"path/filepath"
	"testing"

	"guardian/collector/shared"
	"guardian/model"
)

func TestTimelineWalkBudgetAndOverlap(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "nested")
	for _, rel := range []string{"nested/a/one.php", "nested/b/two.php", "outside/three.php"} {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	tr := model.NewSourceTracker()
	src := tr.Scope(model.DimFileTimeline, shared.PartFileWalk)
	collectFileTimeline([]string{root, nested, nested}, 7, 1, src)
	states := tr.List()
	if len(states) != 2 || states[0].Source != nested || states[0].Status != model.SourceHitLimit ||
		states[0].Count != 1 || states[1].Source != root || states[1].Status != model.SourceRead || states[1].Count != 1 {
		t.Fatalf("unexpected root coverage: %+v", states)
	}
	empty := model.NewSourceTracker()
	if got := collectFileTimeline([]string{filepath.Join(root, "missing")}, 7, 1, empty.Scope(model.DimFileTimeline, shared.PartFileWalk)); len(got) != 0 {
		t.Fatalf("unexpected findings: %+v", got)
	}
	if states := empty.List(); len(states) != 1 || states[0].Status != model.SourceNotFound {
		t.Fatalf("unexpected missing-root coverage: %+v", states)
	}
}
