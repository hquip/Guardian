//go:build linux

package collector

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestMiddlewareEvidenceTargetsSkipOversizedAndMissingFiles(t *testing.T) {
	dir := t.TempDir()
	config := middlewareFixture(t, dir, "nginx.conf", "access_log request.log; error_log errors.log;")
	access := middlewareFixture(t, dir, "request.log", "access log")
	errorLog := middlewareFixture(t, dir, "errors.log", "")
	if err := os.Truncate(errorLog, evidenceMaxFileSize+1); err != nil {
		t.Fatal(err)
	}
	d := discoverMiddleware([]middlewareConfig{{kind: "nginx", path: config}}, SourceScope{})
	d.errorLogs = append(d.errorLogs, filepath.Join(dir, "missing"))
	if got, want := middlewareEvidenceTargets(d), []string{config, access}; !slices.Equal(got, want) {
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
	if len(got) != evidenceMaxPerLogKind || !slices.Equal(got[:3], []string{php, site, nginx}) {
		t.Errorf("active configs must survive the evidence cap: %v", got)
	}
}
