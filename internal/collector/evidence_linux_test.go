//go:build linux

package collector

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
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
	files := readEvidenceTar(t, &b)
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

func readEvidenceTar(t *testing.T, archive io.Reader) map[string]string {
	t.Helper()
	files := map[string]string{}
	r := tar.NewReader(archive)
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
	return files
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

func TestEvidenceManifestExplainsSkippedMiddlewareLogs(t *testing.T) {
	dir := t.TempDir()
	config := middlewareFixture(t, dir, "nginx.conf", "access_log request.log; error_log errors.log; error_log missing; error_log subdir;")
	access := middlewareFixture(t, dir, "request.log", "access log")
	errorLog := middlewareFixture(t, dir, "errors.log", "")
	missing := filepath.Join(dir, "missing")
	subdir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subdir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(errorLog, evidenceMaxLogSize+1); err != nil {
		t.Fatal(err)
	}
	tr := NewSourceTracker()
	var archive bytes.Buffer
	a := evidenceArchive{tar: tar.NewWriter(&archive), scope: tr.Scope("证据留存", "证据包")}
	d := discoverMiddleware([]middlewareConfig{{kind: "nginx", path: config}}, a.scope)
	now := time.Now()
	var oldest string
	for i := 0; i <= evidenceMaxPerLogKind; i++ {
		log := middlewareFixture(t, dir, fmt.Sprintf("catalina.%02d.log", i), "tomcat log")
		mod := now.Add(time.Duration(i) * time.Hour)
		if err := os.Chtimes(log, mod, mod); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			oldest = log
		}
		d.tomcatLogs = append(d.tomcatLogs, log)
	}
	if err := a.collectTargets(middlewareEvidenceTargets(d)); err != nil {
		t.Fatal(err)
	}
	if err := a.finish(tr.List()); err != nil {
		t.Fatal(err)
	}
	if err := a.tar.Close(); err != nil {
		t.Fatal(err)
	}
	files := readEvidenceTar(t, &archive)
	if files["evidence"+access] != "access log" {
		t.Fatal("eligible access log was not archived")
	}
	var statuses []SourceStatus
	if err := json.Unmarshal([]byte(files["evidence/SOURCES.json"]), &statuses); err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct {
		path   string
		state  SourceState
		reason string
	}{
		{missing, SourceNotFound, "无法访问中间件日志"},
		{subdir, SourceNoPermission, "不是普通文件"},
		{errorLog, SourceHitLimit, "超过单文件字节上限"},
		{oldest, SourceHitLimit, "超过归档数量上限"},
	} {
		if _, ok := files["evidence"+want.path]; ok {
			t.Errorf("skipped path archived: %s", want.path)
		}
		var found bool
		for _, got := range statuses {
			if got.Source == want.path && got.Status == want.state && strings.Contains(got.Detail, want.reason) {
				found = strings.Contains(files["evidence/MANIFEST.txt"], fmt.Sprintf("%s  %q  %q", got.Status, got.Source, got.Detail))
			}
		}
		if !found {
			t.Errorf("missing status and reason for %s in the archive manifests", want.path)
		}
	}
}

func TestMiddlewareEvidencePrioritizesConfigWithFindingsOrRouting(t *testing.T) {
	dir := t.TempDir()
	nginx := middlewareFixture(t, dir, "nginx.conf", "include modules/*.conf; include sites/site.conf;")
	for i := 0; i < evidenceMaxPerLogKind+1; i++ {
		middlewareFixture(t, dir, fmt.Sprintf("modules/%02d.conf", i), "# unrelated")
	}
	site := middlewareFixture(t, dir, "sites/site.conf", "root public; access_log logs/access.txt combined;")
	php := middlewareFixture(t, dir, "conf.d/prepend.ini", "auto_prepend_file = /srv/fixture.php")
	d := discoverMiddleware([]middlewareConfig{{kind: "nginx", path: nginx}, {kind: "php", path: php}}, SourceScope{})
	got := middlewareEvidenceTargets(d)
	got = slices.DeleteFunc(got, func(target evidenceTarget) bool { return target.skip != "" })
	if len(got) != evidenceMaxPerLogKind || !slices.Equal(got[:3], []evidenceTarget{{path: php}, {path: site}, {path: nginx}}) {
		t.Errorf("active configs must survive the evidence cap: %v", got)
	}
}

func TestEvidenceBaselineFilesDoNotInheritMiddlewareLogCap(t *testing.T) {
	dir := t.TempDir()
	baseline := middlewareFixture(t, dir, "auth.log", "")
	archive := middlewareFixture(t, dir, "archive.tar.gz", "")
	output, err := os.Stat(archive)
	if err != nil {
		t.Fatal(err)
	}
	capped := evidenceTarget{path: baseline, maxBytes: evidenceMaxLogSize}
	targets := mergeEvidenceTargets([]string{baseline}, []evidenceTarget{capped})
	if len(targets) != 1 {
		t.Fatalf("expected one target after deduplication, got %+v", targets)
	}
	if err := os.Truncate(baseline, evidenceMaxLogSize+1); err != nil {
		t.Fatal(err)
	}
	a := evidenceArchive{tar: tar.NewWriter(io.Discard), output: output}
	if n, err := a.file(capped.path, capped.maxBytes); err != nil || n != 0 {
		t.Error("oversized dynamic log was read")
	}
	if n, err := a.file(targets[0].path, evidenceMaxFile); err != nil || n != evidenceMaxLogSize+1 {
		t.Errorf("baseline file was not read in full: bytes=%d err=%v", n, err)
	}
}

func TestMiddlewareEvidencePrefersNewestEligibleLogs(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	var paths []string
	for i := 0; i <= evidenceMaxPerLogKind; i++ {
		p := middlewareFixture(t, dir, fmt.Sprintf("catalina.2026-12-%02d.log", i+1), "")
		mod := now.Add(time.Duration(i) * time.Hour)
		if err := os.Chtimes(p, mod, mod); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	oversized := middlewareFixture(t, dir, "catalina.out", "")
	if err := os.Truncate(oversized, evidenceMaxLogSize+1); err != nil {
		t.Fatal(err)
	}
	newest := now.Add(24 * time.Hour)
	if err := os.Chtimes(oversized, newest, newest); err != nil {
		t.Fatal(err)
	}
	got := middlewareEvidenceTargets(middlewareDiscovery{tomcatLogs: append(paths, oversized)})
	if len(got) != len(paths)+1 {
		t.Fatalf("got %d targets (including skipped), want %d", len(got), len(paths)+1)
	}
	for i, target := range got[:evidenceMaxPerLogKind] {
		if want := paths[len(paths)-1-i]; target.path != want || target.skip != "" {
			t.Errorf("log %d = %q, want %q", i, target.path, want)
		}
	}
}

func TestMiddlewareEvidenceIncludesMalformedConfig(t *testing.T) {
	dir := t.TempDir()
	p := middlewareFixture(t, dir, "applicationHost.config", "<configuration>")
	d := discoverMiddleware([]middlewareConfig{{kind: "iis", path: p}}, SourceScope{})
	if got := middlewareEvidenceTargets(d); !slices.Equal(got, []evidenceTarget{{path: p}}) {
		t.Errorf("malformed config was not selected for evidence: %+v", got)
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
