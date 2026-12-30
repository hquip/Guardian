package rules

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadYARASymlinkedDirectory(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "target")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "fixture.yar"), []byte("rule fixture { condition: true }"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "rules")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	r, skipped := LoadYARA(link)
	if len(r) != 1 || len(skipped) != 0 || r[0].Source != filepath.Join(link, "fixture.yar") {
		t.Fatalf("rules=%v skipped=%v", r, skipped)
	}
}
