package middleware

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/model"
	"guardian/rules"
)

func TestWebLogSigmaObservesRequestsWithoutClientIP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	lines := []string{
		`{"request":"POST /fixture HTTP/1.1","status":403}`,
		"#Fields: c-ip cs-method cs-uri-stem sc-status",
		"- POST /fixture 403",
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0600); err != nil {
		t.Fatal(err)
	}
	var observed int
	got := collectWebAccessLog(0, []string{path}, nil, model.SourceScope{}, nil, nil, func(e rules.SigmaEvent) {
		observed++
		if e.Fields["cs-method"] != "POST" || e.Fields["cs-uri"] != "/fixture" || e.Fields["c-ip"] != "" {
			t.Errorf("unexpected event fields: %v", e.Fields)
		}
	})
	if observed != 2 || len(got) != 0 {
		t.Fatalf("observed=%d aggregate findings=%v", observed, got)
	}
}

func TestCloudMetadataWebAccessLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	lines := []string{
		`192.0.2.1 - - [10/Jan/2025:00:00:00 +0000] "GET /test?url=http://169.254.169.254/&value=SyntheticNeverReported HTTP/1.1" 403 5 "-" "SyntheticNeverReported"`,
		`{"remote_addr":"192.0.2.2","uri":"/","host":"metadata.google.internal","status":200}`,
		"#Fields: date time c-ip cs-uri-stem cs-host sc-status",
		"2025-01-10 00:00:00 192.0.2.3 / 169.254.170.2 400",
		"invalid line",
		"2025-01-10 00:00:00 192.0.2.4 /index public.example 200",
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	files := []string{path, path + ".missing"}
	items := collectWebAccessLog(0, files, nil, model.SourceScope{}, nil, nil)
	if len(items) != 3 {
		t.Fatalf("got %d web findings, want 3", len(items))
	}
	for _, i := range items {
		if i.RiskScore < 70 || !strings.Contains(strings.Join(i.RiskReasons, " "), "T1552.005") {
			t.Fatalf("metadata request not scored: %+v", i)
		}
	}
	if data, _ := json.Marshal(items); strings.Contains(string(data), "SyntheticNeverReported") {
		t.Fatal("raw metadata request leaked")
	}
	if got := collectWebAccessLog(0, nil, nil, model.SourceScope{}, nil, nil); len(got) != 0 {
		t.Fatalf("empty input generated findings: %v", got)
	}
}

func TestWebAccessLogWithoutClientChecksOnlyIndividualRequests(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	lines := strings.Repeat(`- - - [10/Jan/2025:00:00:00 +0000] "GET /ordinary HTTP/1.1" 403 5 "-" "-"`+"\n", 50) +
		`- - - [10/Jan/2025:00:00:00 +0000] "GET /test?url=http://169.254.169.254/ HTTP/1.1" 403 5 "-" "-"` + "\n" +
		`{"uri":"/.env","status":403}`
	if err := os.WriteFile(path, []byte(lines), 0600); err != nil {
		t.Fatal(err)
	}
	items := collectWebAccessLog(0, []string{path}, nil, model.SourceScope{}, nil, nil)
	if len(items) != 2 || items[0].SamplePath != "169.254.169.254" || items[1].SamplePath != "/.env" {
		t.Fatalf("expected only per-request metadata and sensitive path findings, got %+v", items)
	}
	for _, item := range items {
		if item.ClientIP != "" || item.Hits != 1 || item.Bad4xx != 0 || item.Paths != 0 {
			t.Fatalf("anonymous finding retained per-client information: %+v", item)
		}
	}
}

func TestCloudMetadataWebLogChecksUpstreamBehindFrontend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.jsonl")
	lines := []string{
		`{"remote_addr":"192.0.2.1","uri":"/proxy","host":"public.example","upstream_addr":"169.254.169.254:80","status":200}`,
		`{"remote_addr":"192.0.2.2","uri":"/proxy","host":"public.example","upstream_addr":"192.0.2.50:80","upstream":"http://metadata.google.internal/?token=SyntheticNeverReported","status":200}`,
		`{"remote_addr":"192.0.2.3","uri":"/proxy","host":"public.example","upstream":"backend.example","status":200}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	items := collectWebAccessLog(0, []string{path}, nil, model.SourceScope{}, nil, nil)
	want := map[string]string{"192.0.2.1": "169.254.169.254", "192.0.2.2": "metadata.google.internal"}
	if len(items) != len(want) {
		t.Fatalf("expected two metadata upstream findings, got %d", len(items))
	}
	for _, item := range items {
		if marker := want[item.ClientIP]; marker == "" || item.SamplePath != marker || item.RiskScore < 70 {
			t.Fatalf("wrong metadata upstream finding for %s", item.ClientIP)
		}
		delete(want, item.ClientIP)
	}
	if data, _ := json.Marshal(items); strings.Contains(string(data), "SyntheticNeverReported") {
		t.Fatal("raw upstream value leaked")
	}
}

func TestWebAccessLogIncludesAnonymousRequestsInRouteThreshold(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(t.TempDir(), "access.log")
	lines := []string{
		`{"uri":"/missing.jsp","status":200}`,
		`{"remote_addr":"-","uri":"/missing.jsp","status":200}`,
		`{"remote_addr":"192.0.2.7","uri":"/missing.jsp","status":200}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0600); err != nil {
		t.Fatal(err)
	}
	items := collectWebAccessLog(0, []string{path}, []middlewareRoot{{directory: root}}, model.SourceScope{}, nil, nil)
	want := map[string]int{"192.0.2.7": 1, "": 2}
	for _, item := range items {
		if item.SamplePath != "/missing.jsp" || item.Hits != want[item.ClientIP] {
			t.Fatalf("unexpected route finding: %+v", item)
		}
		delete(want, item.ClientIP)
	}
	if len(want) != 0 {
		t.Fatalf("missing route findings: %+v", want)
	}
}

func TestWebAccessLogMergesAnonymousAlertsByURIAndReason(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	lines := []string{
		`{"remote_addr":"-","uri":"/.env","status":403}`,
		`{"uri":"/.env","status":403}`,
		`{"uri":"/.env","status":403,"host":"metadata.google.internal"}`,
		`{"uri":"/.git/config","status":403}`,
		`{"remote_addr":"192.0.2.7","uri":"/.env","status":403}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0600); err != nil {
		t.Fatal(err)
	}
	items := collectWebAccessLog(0, []string{path}, nil, model.SourceScope{}, nil, nil)
	if len(items) != 4 || items[0].SamplePath != "metadata.google.internal" || items[1].ClientIP != "192.0.2.7" ||
		items[2].ClientIP != "" || items[2].SamplePath != "/.env" || items[2].Hits != 2 ||
		items[3].ClientIP != "" || items[3].SamplePath != "/.git/config" || items[3].Hits != 1 {
		t.Fatalf("expected distinct alerts, merging repeats and ranking known clients first at equal scores: %+v", items)
	}
}

func TestWebAccessLogKeepsAnonymousEvidenceSeparateByFile(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "first.log")
	second := filepath.Join(dir, "second.log")
	want := map[string]string{
		first:  "2026-01-01T00:00:00Z",
		second: "2026-01-02T00:00:00Z",
	}
	for path, stamp := range want {
		if err := os.WriteFile(path, []byte(`{"uri":"/.env","status":403,"time":"`+stamp+`"}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	items := collectWebAccessLog(0, []string{first, second}, nil, model.SourceScope{}, nil, nil)
	for _, item := range items {
		if stamp, ok := want[item.Source]; !ok || item.SampleSource != item.Source || item.LastTime != stamp || item.Hits != 1 {
			t.Fatalf("unexpected log evidence: %+v", item)
		}
		delete(want, item.Source)
	}
	if len(want) != 0 {
		t.Fatalf("missing file evidence: %+v", want)
	}
}
