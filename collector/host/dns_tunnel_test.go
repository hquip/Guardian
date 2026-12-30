package host

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func TestCollectDNSTunnelLogsDefaultDays(t *testing.T) {
	file := filepath.Join(t.TempDir(), "query.log")
	stamp := time.Now().AddDate(0, 0, -3).Format(time.RFC3339)
	data := stamp + " host dnsmasq[123]: query[TXT] abcdefghijklmnopqrstuvwx012345.example.test from 127.0.0.1\n"
	if err := os.WriteFile(file, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	previousDays, previousPaths := shared.EffectiveDays(0, 0), dnsQueryPaths
	t.Cleanup(func() {
		shared.SetDefaultTimelineDays(previousDays)
		dnsQueryPaths = previousPaths
	})
	dnsQueryPaths = []string{file}
	shared.SetDefaultTimelineDays(1)
	if got := CollectDNSTunnelLogs(0); len(got) != 0 {
		t.Fatalf("global cutoff ignored: %+v", got)
	}
	if got := CollectDNSTunnelLogs(7); len(got) != 1 {
		t.Fatalf("explicit cutoff override ignored: %+v", got)
	}
}

func TestDNSTunnelTools(t *testing.T) {
	for _, name := range dnsTunnelTools {
		p := model.ProcessInfo{Name: strings.ToUpper(name) + ".exe"}
		scoreProcess(&p)
		if p.RiskLevel != model.RiskHigh {
			t.Errorf("%s: got %s, want high", name, p.RiskLevel)
		}
	}
	p := model.ProcessInfo{Name: "dnsmasq", Exe: "/opt/godoh/dnsmasq"}
	scoreProcess(&p)
	if p.RiskLevel == model.RiskHigh {
		t.Fatalf("normal process flagged: %+v", p)
	}
}

func TestDNSTunnelLogs(t *testing.T) {
	now := time.Date(2026, 7, 5, 16, 0, 0, 0, time.Local)
	for _, tc := range []struct {
		name string
		line func(name string) string
	}{
		{"dnsmasq", func(name string) string {
			return "Jul  5 15:00:00 host dnsmasq[123]: 11 127.0.0.1/12345 query[TXT] " + name + " from 127.0.0.1\n"
		}},
		{"named", func(name string) string {
			return "05-Jul-2026 15:00:00.014 queries: info: client @0x42 127.0.0.1#12345 (" + name + "): view internal: query: " + name + " IN A + (127.0.0.1)\n"
		}},
		{"named syslog", func(name string) string {
			return "2026-07-05T15:00:00+00:00 host named[123]: client @0x42 127.0.0.1#12345 (" + name + "): query: " + name + " IN NULL + (127.0.0.1)\n"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "query.log")
			tracker := model.NewSourceTracker()
			scope := tracker.Scope(model.DimLogAudit, PartDNSTunnel)
			var clean, suspicious strings.Builder
			clean.WriteString(tc.line("www.example.org"))
			clean.WriteString("Jul  5 15:00:00 host other[123]: dnsmasq[123]: query[TXT] fake.example.org from 127.0.0.1\n")
			for i := range 25 {
				label := fmt.Sprintf("abcdefghijklmnopqrstuvwx0123%02d", i)
				for _, suffix := range []string{"cloudfront.net", "in-addr.arpa", "ip6.arpa", "_dmarc.example.org", "_domainkey.example.org", "_spf.example.org"} {
					clean.WriteString(tc.line(label + "." + suffix))
				}
				name := label + ".tenant.example.co.uk"
				suspicious.WriteString(tc.line(name))
				suspicious.WriteString(tc.line(name + "."))
			}
			if err := os.WriteFile(file, []byte(clean.String()), 0600); err != nil {
				t.Fatal(err)
			}
			if got := collectDNSTunnelLogs([]string{file}, 1, now, scope); len(got) != 0 {
				t.Fatalf("clean logs: %+v", got)
			}
			if sources := tracker.List(); len(sources) != 1 || sources[0].Status != model.SourceRead || sources[0].Count != 151 {
				t.Fatalf("clean log sources: %+v", sources)
			}
			if err := os.WriteFile(file, []byte(suspicious.String()), 0600); err != nil {
				t.Fatal(err)
			}
			got := collectDNSTunnelLogs([]string{file}, 1, now, scope)
			if len(got) != 1 || got[0].RiskLevel != model.RiskHigh || got[0].Time == "" ||
				!strings.Contains(got[0].Detail, "example.co.uk：25") {
				t.Fatalf("suspicious logs: %+v", got)
			}
			if got := collectDNSTunnelLogs([]string{file}, 1, now.AddDate(0, 0, 2), scope); len(got) != 0 {
				t.Fatalf("out-of-window queries: %+v", got)
			}
		})
	}
}

func TestDNSQueryLogSources(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	file := filepath.Join(dir, "clipped.log")
	large := strings.Repeat("other service\n", (8<<20)/len("other service\n")+1)
	long := strings.Repeat("a", 50) + "." + strings.Repeat("b", 50) + ".example.test"
	query := "dnsmasq[1]: query[A] " + long + " from 127.0.0.1\n"
	if err := os.WriteFile(file, []byte(large+query), 0600); err != nil {
		t.Fatal(err)
	}
	tracker := model.NewSourceTracker()
	scope := tracker.Scope(model.DimLogAudit, PartDNSTunnel)
	missing := filepath.Join(dir, "missing.log")
	got := collectDNSTunnelLogs([]string{dir, missing, file}, 0, now, scope)
	if len(got) != 1 || got[0].RiskLevel != model.RiskMedium {
		t.Fatalf("expected medium from one long QNAME at the end of the clipped log: %+v", got)
	}
	want := map[string]model.SourceState{dir: model.SourceUnavailable, missing: model.SourceNotFound, file: model.SourceHitLimit}
	sources := tracker.List()
	if len(sources) != len(want) {
		t.Fatalf("unexpected sources: %+v", sources)
	}
	for _, source := range sources {
		if source.Status != want[source.Source] {
			t.Errorf("%s: got %s, want %s", source.Source, source.Status, want[source.Source])
		}
	}
}
