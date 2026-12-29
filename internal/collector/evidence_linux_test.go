//go:build linux

package collector

import (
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
