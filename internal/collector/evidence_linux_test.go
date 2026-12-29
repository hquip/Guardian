//go:build linux

package collector

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestMiddlewareEvidenceTargetsSkipOversizedAndMissingFiles(t *testing.T) {
	dir := t.TempDir()
	config := middlewareFixture(t, dir, "nginx.conf", "access_log request.log; error_log errors.log;")
	access := middlewareFixture(t, dir, "request.log", "access log")
	errorLog := middlewareFixture(t, dir, "errors.log", "")
	if err := os.Truncate(errorLog, evidenceMaxLogSize+1); err != nil {
		t.Fatal(err)
	}
	d := discoverMiddleware([]middlewareConfig{{kind: "nginx", path: config}}, SourceScope{})
	d.errorLogs = append(d.errorLogs, filepath.Join(dir, "missing"))
	if got, want := middlewareEvidenceTargets(d), []evidenceTarget{{path: config}, {path: access, maxBytes: evidenceMaxLogSize}}; !slices.Equal(got, want) {
		t.Errorf("targets = %v; want %v", got, want)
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
	if _, _, err := readEvidenceFile(capped, output); err == nil {
		t.Error("oversized dynamic log was read")
	}
	if data, _, err := readEvidenceFile(targets[0], output); err != nil || len(data) != evidenceMaxLogSize+1 {
		t.Errorf("baseline file was not read in full: bytes=%d err=%v", len(data), err)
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
	if len(got) != evidenceMaxPerLogKind {
		t.Fatalf("got %d logs, want %d", len(got), evidenceMaxPerLogKind)
	}
	for i, target := range got {
		if want := paths[len(paths)-1-i]; target.path != want {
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
