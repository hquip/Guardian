package middleware

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/model"
)

func writeCardinalityLog(t testing.TB, unique int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "access.log")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(f)
	line := func(ip, path, status, ua string) {
		fmt.Fprintf(w, "%s - - [29/Dec/2026:10:00:00 +0000] \"GET %s HTTP/1.1\" %s 1 \"-\" \"%s\"\n", ip, path, status, ua)
	}
	for i := 0; i < unique; i++ {
		line(fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255), fmt.Sprintf("/assets/%d", i), "200", "browser")
	}
	line("192.0.2.1", "/index", "200", "sqlmap")
	line("192.0.2.2", "/index?cmd=test", "200", "browser")
	for i := 0; i < 240; i++ {
		line("192.0.2.3", fmt.Sprintf("/pages/%d", i), "404", "browser")
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestWebAccessAggregationLimit(t *testing.T) {
	tr := model.NewSourceTracker()
	src := tr.Scope(model.DimWebLog, PartAccessLog)
	path := writeCardinalityLog(t, webLogMaxClients+200)
	got := collectWebAccessLog(0, []string{path}, nil, src, nil, nil)
	items := map[string]model.WebLogItem{}
	for _, item := range got {
		items[item.ClientIP] = item
	}
	if len(items) != 3 || items["192.0.2.1"].UserAgent != "sqlmap" ||
		items["192.0.2.2"].SamplePath != "/index?cmd=test" ||
		items["192.0.2.3"].Paths != webLogMaxPaths || items["192.0.2.3"].Bad4xx < 50 {
		t.Fatalf("unexpected findings: %+v", got)
	}
	for _, s := range tr.List() {
		if s.Status == model.SourceHitLimit && s.Count <= webLogMaxClients+webLogRiskReserve {
			return
		}
	}
	t.Fatalf("missing bounded aggregation status: %+v", tr.List())
}

func TestWebAccessKeepsBenignClientsEvictable(t *testing.T) {
	var log strings.Builder
	for i := 0; i < webLogMaxClients; i++ {
		line := fmt.Sprintf("10.%d.%d.%d - - [29/Dec/2026:10:00:00 +0000] \"GET /index HTTP/1.1\" 200 1 \"-\" \"browser\"\n", i>>16, i>>8&255, i&255)
		log.WriteString(strings.Repeat(line, 20))
	}
	for i := 0; i <= webLogMaxPaths; i++ {
		fmt.Fprintf(&log, "192.0.2.1 - - [29/Dec/2026:10:00:00 +0000] \"GET /pages/%d HTTP/1.1\" 200 1 \"-\" \"browser\"\n", i)
	}
	path := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(path, []byte(log.String()), 0600); err != nil {
		t.Fatal(err)
	}
	got := collectWebAccessLog(0, []string{path}, nil, model.SourceScope{}, nil, nil)
	if len(got) != 1 || got[0].ClientIP != "192.0.2.1" || got[0].Paths != webLogMaxPaths || got[0].Bad4xx != 0 {
		t.Fatalf("unexpected findings: %+v", got)
	}
}

func TestWebAccessCountsFirstProbationRequest(t *testing.T) {
	var log strings.Builder
	for i := 0; i < webLogMaxClients; i++ {
		fmt.Fprintf(&log, "10.%d.%d.%d - - [29/Dec/2026:10:00:00 +0000] \"GET /index HTTP/1.1\" 200 1 \"-\" \"browser\"\n", i>>16, i>>8&255, i&255)
	}
	for i, firstStatus := range []string{"404", "200", "200"} {
		ip := fmt.Sprintf("192.0.2.%d", i+1)
		fmt.Fprintf(&log, "%s - - [29/Dec/2026:10:00:00 +0000] \"GET /index HTTP/1.1\" %s 1 \"-\" \"browser\"\n", ip, firstStatus)
		line := fmt.Sprintf("%s - - [29/Dec/2026:10:00:00 +0000] \"GET /index HTTP/1.1\" 404 1 \"-\" \"browser\"\n", ip)
		log.WriteString(strings.Repeat(line, 19+i/2))
	}
	path := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(path, []byte(log.String()), 0600); err != nil {
		t.Fatal(err)
	}
	got := collectWebAccessLog(0, []string{path}, nil, model.SourceScope{}, nil, nil)
	if len(got) != 2 ||
		got[0].ClientIP != "192.0.2.1" || got[0].Hits != 20 || got[0].Bad4xx != 20 ||
		got[1].ClientIP != "192.0.2.3" || got[1].Hits != 21 || got[1].Bad4xx != 20 {
		t.Fatalf("unexpected findings: %+v", got)
	}
}

func BenchmarkWebAccessHighCardinality(b *testing.B) {
	path := writeCardinalityLog(b, 200000)
	fi, err := os.Stat(path)
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(fi.Size())
	b.ReportAllocs()
	for b.Loop() {
		collectWebAccessLog(0, []string{path}, nil, model.SourceScope{}, nil, nil)
	}
}

func TestServerLogByteLimit(t *testing.T) {
	for _, tt := range []struct {
		name, body string
		cap        int64
		want       string
		state      model.SourceState
	}{
		{"tail", "old-hit\n" + strings.Repeat("x", 64) + "partial-hit\nnew-hit\n", 25, "new-hit", model.SourceHitLimit},
		{"boundary", "old-hit\nnew-hit\n", 8, "new-hit", model.SourceHitLimit},
		{"exact", "new-hit", 7, "new-hit", model.SourceRead},
		{"empty", "", 25, "", model.SourceRead},
		{"compressed.gz", "new-hit\npartial-hit" + strings.Repeat("x", 64), 19, "new-hit", model.SourceHitLimit},
		{"invalid.gz", "bad gzip", 25, "", model.SourceHitLimit},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tt.name)
			if tt.name == "compressed.gz" {
				f, err := os.Create(path)
				if err != nil {
					t.Fatal(err)
				}
				w := gzip.NewWriter(f)
				if _, err := w.Write([]byte(tt.body)); err != nil {
					t.Fatal(err)
				}
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, []byte(tt.body), 0600); err != nil {
				t.Fatal(err)
			}
			tr := model.NewSourceTracker()
			got := scanLogSignatures(logScanSpec{Paths: []string{path}, Signatures: []string{"-hit"},
				PerFile: 10, Total: 10, MaxBytes: tt.cap, Scope: tr.Scope(model.DimLogAudit, PartServerLog)})
			if tt.want == "" && len(got) != 0 || tt.want != "" && (len(got) != 1 || !strings.HasSuffix(got[0].Detail, tt.want)) {
				t.Fatalf("unexpected findings: %+v", got)
			}
			if states := tr.List(); len(states) != 1 || states[0].Status != tt.state {
				t.Fatalf("unexpected source status: %+v", states)
			}
		})
	}
}
