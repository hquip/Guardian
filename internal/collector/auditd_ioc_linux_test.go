//go:build linux

package collector_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/internal/ai"
	"guardian/internal/collector"
	"guardian/internal/ioc"
	"guardian/internal/recovery"
	"guardian/internal/report"
)

func TestRedactedAuditCommandMatchesIOCWithoutDisclosure(t *testing.T) {
	const indicator = "ioc-fixture.example"
	const payload = "curl http://169.254.169.254/latest/meta-data/ https://" + indicator + "/private-fixture-token"
	const prefix = " msg=audit(1700000000.125:44): "
	for _, tt := range []struct{ name, line string }{
		{"EXECVE", `type=EXECVE` + prefix + `argc=3 a0="curl" a1="http://169.254.169.254/latest/meta-data/" a2="https://` + indicator + `/private-fixture-token"`},
		{"USER_CMD", "type=USER_CMD" + prefix + "cmd=" + hex.EncodeToString([]byte(payload))},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "audit.log"), []byte(tt.line+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			scan := collector.ScanResult{EventLogs: collector.CollectAuditLogFixture(dir)}
			if len(scan.EventLogs) != 1 || !strings.Contains(scan.EventLogs[0].Detail, "已隐藏原命令") {
				t.Fatal("expected one redacted audit finding")
			}
			if got := ioc.Annotate(&scan, ioc.Parse("absent-fixture.example")); got != 0 {
				t.Fatalf("unrelated IOC matched %d findings", got)
			}
			if got := ioc.Annotate(&scan, ioc.Parse(indicator)); got != 1 || scan.EventLogs[0].RiskLevel != collector.RiskHigh {
				t.Fatalf("expected one high-risk IOC finding, got %d hits", got)
			}

			check := func(surface string, body []byte, err error) {
				t.Helper()
				if err != nil {
					t.Fatalf("%s: %v", surface, err)
				}
				text := string(body)
				if strings.Contains(text, indicator) || strings.Contains(text, "private-fixture-token") ||
					strings.Contains(text, hex.EncodeToString([]byte(payload))) {
					t.Errorf("%s disclosed hidden command content", surface)
				}
				if !strings.Contains(text, "已隐藏的命令内容") {
					t.Errorf("%s did not show the generic IOC alert", surface)
				}
			}
			body, err := json.Marshal(scan)
			check("scan JSON", body, err)
			var decoded collector.ScanResult
			if err := json.Unmarshal(body, &decoded); err != nil {
				t.Fatal(err)
			}
			if ioc.Annotate(&decoded, ioc.Parse(indicator)) != 0 {
				t.Fatal("hidden matcher survived JSON serialization")
			}
			body, err = report.HTML(scan)
			check("scan HTML", body, err)

			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request struct{ Input string }
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					http.Error(w, "invalid fixture request", http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{"output_text": request.Input})
			}))
			defer provider.Close()
			client := ai.NewClient(ai.Config{APIKey: "fixture", BaseURL: provider.URL, IncludeSensitive: true})
			rep, err := client.Analyze(context.Background(), scan, recovery.Plan{})
			if err != nil {
				t.Fatal(err)
			}
			body, err = ai.JSON(rep)
			check("AI report JSON", body, err)
			body, err = ai.HTML(rep)
			check("AI report HTML", body, err)

			if got := ioc.ApplyWhitelist(&scan, ioc.Parse("absent-fixture.example")); got != 0 || scan.EventLogs[0].RiskLevel != collector.RiskHigh {
				t.Fatalf("unrelated whitelist changed a finding: %d hits", got)
			}
			if got := ioc.ApplyWhitelist(&scan, ioc.Parse(indicator)); got != 1 || scan.EventLogs[0].RiskLevel != collector.RiskInfo || scan.EventLogs[0].RiskScore != 0 {
				t.Fatalf("expected the whitelisted audit IOC to be downgraded, got %d hits", got)
			}
			body, err = json.Marshal(scan)
			check("whitelisted scan JSON", body, err)
		})
	}
}
