package memshell

import (
	"os"
	"path/filepath"
	"testing"

	"guardian/model"
)

func TestRuleWalkVisitLimit(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	for _, path := range []string{filepath.Join(root, "a", "first.php"), filepath.Join(root, "b", "second.php"), filepath.Join(other, "third.php")} {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("synthetic-marker"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	tr := model.NewSourceTracker()
	rules := []ScanRule{{Name: "fixture", Threshold: 1, Strings: []string{"synthetic-marker"}}}
	got := collectRuleHits(rules, []string{root, other}, 1, tr.Scope("规则引擎", "文件规则扫描"))
	if len(got) != 1 || filepath.Base(got[0].Path) != "first.php" {
		t.Fatalf("unexpected findings: %+v", got)
	}
	if states := tr.List(); len(states) != 1 || states[0].Source != root || states[0].Status != model.SourceHitLimit || states[0].Count != 1 {
		t.Fatalf("unexpected visit coverage: %+v", states)
	}
	if got := collectRuleHits(nil, []string{root}, 1, model.SourceScope{}); len(got) != 0 {
		t.Fatalf("unexpected findings without rules: %+v", got)
	}
}
