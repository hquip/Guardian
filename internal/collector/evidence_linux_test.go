//go:build linux

package collector

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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

func TestEvidenceProcSnapshots(t *testing.T) {
	root := t.TempDir()
	pid := filepath.Join(root, "123")
	fds := filepath.Join(pid, "fd")
	if err := os.MkdirAll(fds, 0700); err != nil {
		t.Fatal(err)
	}
	for _, fd := range []string{"0", "1"} {
		if err := os.Symlink("socket:[1234]", filepath.Join(fds, fd)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(pid, "maps"), []byte("1000-2000 r-xp /usr/bin/example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tr := NewSourceTracker()
	scope := tr.Scope("证据留存", "证据包")
	if got := string(evidenceProcSnapshot(root, "fd", scope, 4096, 1)); strings.Count(got, "socket:[1234]") != 1 {
		t.Fatalf("descriptor snapshot: %q", got)
	}
	if got := string(evidenceProcSnapshot(root, "maps", scope, 4096, 8)); !strings.Contains(got, "=== PID 123 ===\n1000-2000 r-xp") {
		t.Fatalf("maps snapshot: %q", got)
	}
	if got := evidenceProcSnapshot(root, "maps", scope, 20, 8); len(got) > 20 {
		t.Fatalf("maps exceeded budget: %q", got)
	}
	statuses := map[string]SourceState{}
	for _, s := range tr.List() {
		statuses[s.Source] = s.Status
	}
	if statuses[fds] != SourceHitLimit || statuses[filepath.Join(pid, "maps")] != SourceHitLimit {
		t.Fatal(statuses)
	}
}

func TestEvidenceNetNSSnapshot(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ss"), nil, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	for _, tt := range []struct {
		name, output string
		listStatus   SourceState
		wantCalls    int
	}{
		{"named", "blue (id: 1)\n", SourceRead, 4},
		{"empty", "", SourceRead, 0},
		{"no ip", "", SourceMissingDep, 0},
		{"denied", "", SourceNoPermission, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tr := NewSourceTracker()
			calls := 0
			var data strings.Builder
			evidenceNamedNetNS(t.TempDir(), tr.Scope("证据留存", "证据包"), func(scope SourceScope, source string, _ int64, binary string, args ...string) []byte {
				if binary != "ip" {
					t.Fatalf("unexpected command: %q", binary)
				}
				if source == "ip netns list" {
					scope.Record(source, tt.listStatus, len(tt.output), "")
					return []byte(tt.output)
				}
				calls++
				if len(args) < 4 || strings.Join(args[:3], " ") != "netns exec blue" {
					t.Fatalf("unexpected args: %q", args)
				}
				scope.NoPermission(source, "Operation not permitted")
				return nil
			}, &data, map[string]bool{})
			if calls != tt.wantCalls || (data.Len() > 0) != (calls > 0) {
				t.Fatalf("calls=%d output=%q", calls, data.String())
			}
			statuses := map[string]SourceState{}
			for _, s := range tr.List() {
				statuses[s.Source] = s.Status
			}
			if statuses["ip netns list"] != tt.listStatus ||
				(statuses["命名网络命名空间"] == SourceNotFound) != (tt.name == "empty") ||
				(calls > 0 && statuses[`ip netns exec "blue" ss -anp`] != SourceNoPermission) {
				t.Fatal(statuses)
			}
		})
	}
}

func TestEvidenceProcNetNS(t *testing.T) {
	root := t.TempDir()
	for pid, inode := range map[string]string{
		"self": "net:[1]", "10": "net:[1]", "20": "net:[2]", "30": "net:[3]",
		"31": "net:[3]", "40": "net:[4]",
	} {
		dir := filepath.Join(root, pid, "ns")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(inode, filepath.Join(dir, "net")); err != nil {
			t.Fatal(err)
		}
	}
	for _, limit := range []int{1, 2} {
		tr := NewSourceTracker()
		seen := map[string]bool{"net:[2]": true}
		got := evidenceProcNetNS(root, tr.Scope("证据留存", "证据包"), seen, limit)
		want := []evidenceNetNSProcess{{"30", "net:[3]"}, {"40", "net:[4]"}}[:limit]
		status := SourceRead
		if limit == 1 {
			status = SourceHitLimit
		}
		if sources := tr.List(); !slices.Equal(got, want) || len(sources) != 1 || sources[0].Status != status {
			t.Fatalf("limit %d: got %v, sources %+v", limit, got, sources)
		}
	}
	tr := NewSourceTracker()
	if got := evidenceProcNetNS(t.TempDir(), tr.Scope("证据留存", "证据包"), map[string]bool{}, 2); len(got) != 0 {
		t.Fatal(got)
	}
	if got := tr.List(); len(got) != 1 || got[0].Status != SourceNotFound {
		t.Fatal(got)
	}
}

func TestEvidenceCaptureProcNetNS(t *testing.T) {
	bin := t.TempDir()
	for _, cmd := range []string{"ip", "ss"} {
		if err := os.WriteFile(filepath.Join(bin, cmd), nil, 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	target, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	tr := NewSourceTracker()
	calls := 0
	evidenceCaptureProcNetNS("/proc", evidenceNetNSProcess{strconv.Itoa(os.Getpid()), target},
		tr.Scope("证据留存", "证据包"), func(scope SourceScope, source string, _ int64, name string, args ...string) []byte {
			calls++
			if name != "nsenter" || len(args) < 3 || args[1] != "--" {
				t.Fatalf("unexpected command: %s %v", name, args)
			}
			if got, err := os.Readlink(strings.TrimPrefix(args[0], "--net=")); err != nil || got != target {
				t.Fatalf("pinned namespace = %q, %v", got, err)
			}
			return collectLinuxCommand(scope, source, 1024, name, args...)
		}, &out)
	if calls != 4 || !strings.Contains(out.String(), "ss -anp") || !strings.Contains(out.String(), target) {
		t.Fatalf("calls=%d netns=%q", calls, out.String())
	}
	for _, source := range tr.List() {
		if source.Status != SourceMissingDep {
			t.Fatal(source)
		}
	}
}
