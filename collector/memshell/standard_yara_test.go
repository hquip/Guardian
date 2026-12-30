package memshell

import (
	"os"
	"path/filepath"
	"testing"

	"guardian/model"
	"guardian/rules"
)

func TestStandardYARAScansArbitraryFileExtensions(t *testing.T) {
	r, skipped := rules.ParseYARA("test.yar", []byte("rule marker { strings: $a = \"scanner-marker\" condition: $a }"))
	if len(r) != 1 || len(skipped) != 0 {
		t.Fatalf("rules=%v skipped=%v", r, skipped)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.unknown")
	if err := os.WriteFile(path, []byte("scanner-marker"), 0o600); err != nil {
		t.Fatal(err)
	}
	hits := YaraScanDirWithRules(dir, WithStandardYARA(AllRules(), r), model.SourceScope{})
	if len(hits) != 1 || hits[0].Rule != "marker" || hits[0].Path != path || hits[0].RiskLevel != model.RiskMedium {
		t.Fatalf("unexpected matches: %+v", hits)
	}
}
