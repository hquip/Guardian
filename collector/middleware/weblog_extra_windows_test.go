package middleware

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestWebServerLogsHTTPErrorDirectoryPatterns(t *testing.T) {
	dir := t.TempDir()
	want := []string{filepath.Join(dir, "HTTPERR", "httperr*.log"), filepath.Join(dir, "httperr*.log")}
	if got := httpErrorLogPatterns(dir); !slices.Equal(got, want) {
		t.Fatalf("HTTPERR patterns = %q, want %q", got, want)
	}
	for _, invalid := range []string{"", "relative", `%UNKNOWN%\logs`} {
		if got := httpErrorLogPatterns(invalid); len(got) != 0 {
			t.Errorf("unexpected patterns for %q: %q", invalid, got)
		}
	}
}
