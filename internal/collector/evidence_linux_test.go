//go:build linux

package collector

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEvidenceArchiveFilesAndSourceGaps(t *testing.T) {
	root := t.TempDir()
	journal := filepath.Join(root, "system.journal")
	rotated := filepath.Join(root, "audit.log.1.gz")
	missing := filepath.Join(root, "audit.log")
	for _, path := range []string{journal, rotated} {
		if err := os.WriteFile(path, []byte("original binary"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var b bytes.Buffer
	tr := NewSourceTracker()
	a := evidenceArchive{tar: tar.NewWriter(&b), scope: tr.Scope("证据留存", "证据包")}
	for _, path := range auditLogPaths(root, a.scope) {
		if _, err := a.file(path, 64); err != nil {
			t.Fatal(err)
		}
	}
	budget, count := int64(64), 0
	if err := a.journals(root, &budget, &count); err != nil {
		t.Fatal(err)
	}
	skipped := filepath.Join(root, "large")
	if err := os.WriteFile(skipped, []byte("long"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.file(skipped, 1); err != nil {
		t.Fatal(err)
	}
	if err := a.finish(tr.List()); err != nil {
		t.Fatal(err)
	}
	if err := a.tar.Close(); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	r := tar.NewReader(&b)
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		files[h.Name] = string(raw)
	}
	for _, p := range []string{journal, rotated} {
		if files["evidence"+p] != "original binary" {
			t.Fatalf("missing %s", p)
		}
	}
	var statuses []SourceStatus
	if err := json.Unmarshal([]byte(files["evidence/SOURCES.json"]), &statuses); err != nil {
		t.Fatal(err)
	}
	m := map[string]SourceState{}
	for _, s := range statuses {
		m[s.Source] = s.Status
	}
	if m[missing] != SourceNotFound || m[skipped] != SourceHitLimit || m[journal] != SourceRead {
		t.Fatal(m)
	}
	for _, want := range []string{"未完整读取/缺失来源清单", missing, skipped, "/SOURCES.json"} {
		if !strings.Contains(files["evidence/MANIFEST.txt"], want) {
			t.Fatalf("manifest missing %s", want)
		}
	}
	if _, ok := files["evidence"+skipped]; ok {
		t.Fatal("archived incomplete file")
	}
}

func TestEvidenceArchiveEmptyJournal(t *testing.T) {
	tr := NewSourceTracker()
	root := t.TempDir()
	a := evidenceArchive{scope: tr.Scope("证据留存", "证据包")}
	budget, count := int64(64), 0
	if err := a.journals(root, &budget, &count); err != nil {
		t.Fatal(err)
	}
	if got := tr.List(); len(got) != 2 || got[1].Status != SourceNotFound {
		t.Fatal(got)
	}
}
