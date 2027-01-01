package host

import (
	"os"
	"path/filepath"
	"testing"

	"guardian/model"
)

func TestWebConfigVisitLimit(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a", "b"} {
		dir := filepath.Join(root, name)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "application.properties"), []byte("password=synthetic-fixture-value\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	tr := model.NewSourceTracker()
	got := scanWebConfigSecrets(root, 2, tr.Scope(model.DimPersistence, "服务端取证补全"))
	if len(got) != 1 {
		t.Fatalf("want one fixture finding before the cap, got %+v", got)
	}
	if states := tr.List(); len(states) != 1 || states[0].Status != model.SourceHitLimit || states[0].Count != 2 {
		t.Fatalf("unexpected visit coverage: %+v", states)
	}
	if got := scanWebConfigSecrets(t.TempDir(), 2, model.SourceScope{}); len(got) != 0 {
		t.Fatalf("unexpected findings: %+v", got)
	}
}
