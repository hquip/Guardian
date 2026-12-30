package middleware

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func TestWebFloodCountsExistingKeysAfterLimit(t *testing.T) {
	at := time.Unix(1767225660, 0)
	hit := webHit{host: "fixture", ip: "192.0.2.1", path: "/known", status: "503"}
	var f webFlood
	f.add(at, hit)
	for i := 1; i <= webFloodMaxKeys-4; i++ {
		f.add(at.Add(time.Duration(i)*time.Minute), webHit{host: hit.host, ip: hit.ip})
		if f.keys == webFloodMaxKeys {
			break
		}
	}
	for range 699 {
		f.add(at, hit)
	}
	f.add(at, webHit{host: hit.host, ip: "192.0.2.2", path: hit.path})
	f.add(at, webHit{host: hit.host, ip: hit.ip, path: "/unknown"})
	f.add(at.Add(1000000*time.Minute), hit)
	key := webFloodKey{host: hit.host, minute: at.Unix() / 60}
	b := f.minutes[key]
	if f.keys != webFloodMaxKeys || !f.limited || b.hits != 702 || b.failures != 700 ||
		len(b.clients) != 1 || b.clients[netip.MustParseAddr(hit.ip)] != 701 ||
		len(b.routes) != 1 || b.routes[hit.path].hits != 701 || len(b.routes[hit.path].clients) != 1 ||
		f.minutes[webFloodKey{host: hit.host, minute: key.minute + 1000000}] != nil {
		t.Fatalf("unexpected budget or counts: keys=%d, bucket=%+v", f.keys, b)
	}
	got := f.findings("access.log")
	if len(got) != 1 || got[0].Hits != 702 || got[0].RiskLevel != model.RiskHigh {
		t.Fatalf("expected one high-confidence flood: %+v", got)
	}
}

func TestWebFloodFromAccessLog(t *testing.T) {
	for _, tc := range []struct {
		name      string
		n         int
		ips       int
		status    int
		timestamp func(int) string
		want      model.RiskLevel
	}{
		{"ordinary", 1200, 60, 200, func(int) string { return "02/Jan/2026:00:01:01 +0000" }, ""},
		{"spread across minutes", 1200, 1, 503, func(i int) string { return fmt.Sprintf("02/Jan/2026:00:%02d:01 +0000", i%60) }, ""},
		{"invalid time", 1500, 60, 503, func(int) string { return "unparsed" }, ""},
		{"empty", 0, 1, 200, func(int) string { return "" }, ""},
		{"single IP moderate", 700, 1, 200, func(int) string { return "02/Jan/2026:00:01:01 +0000" }, model.RiskMedium},
		{"single IP severe", 700, 1, 502, func(int) string { return "02/Jan/2026:00:01:01 +0000" }, model.RiskHigh},
		{"distributed", 1200, 60, 503, func(int) string { return "02/Jan/2026:00:01:01 +0000" }, model.RiskHigh},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			log := filepath.Join(dir, "access.log")
			var content strings.Builder
			for i := range tc.n {
				fmt.Fprintf(&content, "192.0.2.%d - - [%s] \"GET /search?q=%d HTTP/1.1\" %d 1\n", i%tc.ips+1, tc.timestamp(i), i%5, tc.status)
			}
			if err := os.WriteFile(log, []byte(content.String()), 0o600); err != nil {
				t.Fatal(err)
			}
			got := collectWebAccessLog(0, []string{log}, nil, model.SourceScope{}, nil, nil)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected findings: %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].RiskLevel != tc.want || got[0].Hits != tc.n ||
				!strings.HasPrefix(got[0].RiskReasons[0], shared.WebFloodReasonPrefix) ||
				(tc.ips > 1 && (got[0].ClientIP != "" || !strings.Contains(got[0].RiskReasons[0], "/search"))) {
				t.Fatalf("burst not attributed correctly: %+v", got)
			}
		})
	}
}
