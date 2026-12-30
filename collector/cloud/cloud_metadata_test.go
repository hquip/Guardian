package cloud

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/collector/forensics"
	"guardian/collector/shared"
)

func TestCloudMetadataIndicators(t *testing.T) {
	tests := []struct {
		raw, want string
		history   bool
	}{
		{"http://169.254.169.254/latest/meta-data/", "169.254.169.254", false},
		{"/fetch?url=http%3A%2F%2F100.100.100.200%2F", "100.100.100.200", false},
		{"http://169.254.170.2/", "169.254.170.2", false},
		{"metadata.google.internal:80", "metadata.google.internal", false},
		{"/latest/meta-data/iam", "/latest/meta-data", false},
		{"/meta-data/ram/security-credentials/svc", "/meta-data/ram/security-credentials", false},
		{"/metadata/instance?api-version=1", "/metadata/instance", false},
		{"latest/meta-data/", "/latest/meta-data", true},
		{"security-credentials/", "security-credentials", true},
		{"/metadata/instances", "", false},
		{"http://metadata.google.internal.example/", "", false},
		{"http://169.254.169.2540/", "", false},
		{"", "", false},
		{"/%ZZ", "", false},
	}
	for _, test := range tests {
		if got := shared.CloudMetadataIndicator(test.raw, test.history); got != test.want {
			t.Errorf("indicator(%q, %v) = %q, want %q", test.raw, test.history, got, test.want)
		}
	}
}

func TestCloudMetadataCommandHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".bash_history")
	if err := os.WriteFile(path, []byte("echo regular\ncurl -H 'X-Token: SyntheticNeverReported' http://100.100.100.200/latest/meta-data/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	items := forensics.CollectCmdHistoryFrom([]string{path, path + ".missing"})
	if len(items) != 1 || !strings.Contains(items[0].Command, "100.100.100.200") ||
		!strings.Contains(strings.Join(items[0].RiskReasons, " "), "T1552.005") {
		t.Fatalf("unexpected metadata command findings: %+v", items)
	}
	if data, _ := json.Marshal(items); strings.Contains(string(data), "SyntheticNeverReported") {
		t.Fatal("raw metadata command leaked")
	}
	if got := forensics.CollectCmdHistoryFrom(nil); len(got) != 0 {
		t.Fatalf("empty input generated findings: %v", got)
	}
}

func TestCloudMetadataHistoryMatchesHiddenText(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".bash_history")
	history := "ApprovedProbe curl -H 'X-Token: SyntheticNeverReported' http://169.254.169.254/ --proxy http://ioc.example:80\n" +
		"curl http://other.example/\n"
	if err := os.WriteFile(path, []byte(history), 0o600); err != nil {
		t.Fatal(err)
	}
	items := forensics.CollectCmdHistoryFrom([]string{path})
	if len(items) != 2 {
		t.Fatalf("expected two command findings, got %d", len(items))
	}
	for _, indicator := range []string{"approvedprobe", "IOC.example", "169.254.169.254", "SyntheticNeverReported"} {
		if !items[0].HiddenCommandContains(indicator) {
			t.Fatal("missing match against hidden metadata command")
		}
	}
	for _, indicator := range []string{"", "no-match", "69.254.169.254"} {
		if items[0].HiddenCommandContains(indicator) {
			t.Fatal("unexpected match against hidden metadata command")
		}
	}
	if items[1].HiddenCommandContains("other.example") {
		t.Fatal("non-metadata command should not store a hidden copy")
	}
	data, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	for _, hidden := range []string{"ApprovedProbe", "ioc.example", "SyntheticNeverReported"} {
		if strings.Contains(strings.ToLower(string(data)), strings.ToLower(hidden)) {
			t.Fatal("hidden command text leaked into JSON")
		}
	}
}
