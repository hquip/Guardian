package ai

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"guardian/internal/collector"
	"guardian/internal/recovery"
)

func TestAnalyzeParsesResponsesAPIOutput(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer test-key" {
			t.Fatalf("Authorization = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"output":[{"content":[{"type":"output_text","text":"## 管理层摘要\n需要隔离并恢复。"}]}]}`))
	}))
	defer srv.Close()

	cfg := Config{Endpoint: srv.URL, APIKey: "test-key", Model: "test-model"}
	rep, err := NewClient(cfg).Analyze(context.Background(), collector.ScanResult{}, recovery.Plan{})
	if err != nil {
		t.Fatalf("Analyze returned error: %v", err)
	}
	if !strings.Contains(rep.RawModelText, "管理层摘要") {
		t.Fatalf("RawModelText = %q", rep.RawModelText)
	}
	if rep.FallbackGenerated {
		t.Fatal("expected real AI report, got fallback")
	}
}

func TestAnalyzeWithoutKeyFallsBack(t *testing.T) {
	rep, err := NewClient(Config{}).Analyze(context.Background(), collector.ScanResult{}, recovery.Plan{})
	if err == nil {
		t.Fatal("expected missing key error")
	}
	if !rep.FallbackGenerated {
		t.Fatal("expected fallback report")
	}
}

func TestBuildPromptRedactsByDefault(t *testing.T) {
	scan := collector.ScanResult{
		Host: collector.HostInfo{Hostname: "secret-host"},
		Processes: []collector.ProcessInfo{{
			Name:      "bad.exe",
			Exe:       `C:\Users\Alice\bad.exe`,
			Cmdline:   `C:\Users\Alice\bad.exe --token secret`,
			RiskLevel: collector.RiskHigh,
		}},
	}
	prompt, err := BuildPrompt(scan, recovery.Plan{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(prompt, "secret-host") || strings.Contains(prompt, `C:\Users\Alice`) {
		t.Fatalf("prompt was not redacted: %s", prompt)
	}
}

func TestBaseURLBuildsResponsesEndpoint(t *testing.T) {
	cases := map[string]string{
		"https://api.example.com":              "https://api.example.com/v1/responses",
		"https://api.example.com/":             "https://api.example.com/v1/responses",
		"https://api.example.com/v1":           "https://api.example.com/v1/responses",
		"https://api.example.com/v1/responses": "https://api.example.com/v1/responses",
	}
	for in, want := range cases {
		got := normalizeConfig(Config{BaseURL: in}).Endpoint
		if got != want {
			t.Fatalf("Endpoint for %q = %q, want %q", in, got, want)
		}
	}
}
