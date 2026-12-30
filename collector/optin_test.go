package collector

import (
	"strings"
	"testing"
)

func TestOptInCoverageNotes(t *testing.T) {
	note := func(goos string, opt ScanOptions) string {
		for _, c := range buildCoverageFor(goos, opt, &ScanResult{}) {
			if c.Dimension == dimPersist {
				return c.Note
			}
		}
		t.Fatal("persistence coverage missing")
		return ""
	}
	if got := note("linux", ScanOptions{}); !strings.Contains(got, "-cloud-imds") || !strings.Contains(got, "-k8s-api") {
		t.Fatalf("linux note=%q", got)
	}
	if got := note("windows", ScanOptions{}); !strings.Contains(got, "-cloud-imds") || strings.Contains(got, "-k8s-api") {
		t.Fatalf("windows note=%q", got)
	}
	if got := note("linux", ScanOptions{SkipPersistence: true}); strings.Contains(got, "默认关闭") {
		t.Fatalf("skipped note=%q", got)
	}
	SetCloudIMDS(true)
	SetK8sAPI(true)
	defer SetCloudIMDS(false)
	defer SetK8sAPI(false)
	if got := note("linux", ScanOptions{}); strings.Contains(got, "默认关闭") {
		t.Fatalf("enabled note=%q", got)
	}
	if got := strings.Join(enabledOptInProbes("linux"), " "); got != "-cloud-imds -k8s-api" {
		t.Fatalf("enabled Linux probes = %q", got)
	}
	if got := strings.Join(enabledOptInProbes("windows"), " "); got != "-cloud-imds" {
		t.Fatalf("enabled Windows probes = %q", got)
	}
}
