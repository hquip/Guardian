package collector

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWebAccessLogCorrelatesRepeatedScriptHitsWithDisk(t *testing.T) {
	dir := t.TempDir()
	config := middlewareFixture(t, dir, "nginx.conf", `http {
		root site;
		access_log request.txt combined;
		server { location /aliased/ { alias custom; } }
	}`)
	middlewareFixture(t, dir, "site/real.php", "")
	middlewareFixture(t, dir, "custom/present.jsp", "")
	var b strings.Builder
	now := time.Now()
	log := func(n int, ip, uri, code string, ts time.Time) {
		for i := range n {
			fmt.Fprintf(&b, "%s - - [%s] \"GET %s?nonce=%d HTTP/1.1\" %s 5\n", ip, ts.Format("02/Jan/2006:15:04:05 -0700"), uri, i, code)
		}
	}
	log(2, "192.0.2.1", "/missing.jsp", "200", now)
	log(1, "192.0.2.2", "/m%69ssing.jsp", "200", now)
	log(3, "192.0.2.3", "/real.php", "200", now)
	log(3, "192.0.2.3", "/aliased/present.jsp", "200", now)
	log(3, "192.0.2.4", "/healthz", "200", now)
	log(3, "192.0.2.4", "/favicon.ico", "200", now)
	log(3, "192.0.2.5", "/bad.php", "404", now)
	log(2, "192.0.2.6", "/not-repeated.php", "200", now)
	log(1, "192.0.2.6", "/not-repeated.php", "200", now.AddDate(0, 0, -30))
	log(3, "192.0.2.7", "/unmapped.html", "200", now)
	log(3, "192.0.2.8", "/unmapped", "200", now)
	log(3, "192.0.2.1", "/a-static-uri.html", "200", now)
	fp := middlewareFixture(t, dir, "request.txt", b.String())
	missing := filepath.Join(dir, "missing.log")
	broken := middlewareFixture(t, dir, "broken.log.gz", "not gzip")
	d := discoverMiddleware([]middlewareConfig{{kind: "nginx", path: config}}, SourceScope{})
	tracker := NewSourceTracker()
	scope := tracker.Scope(DimWebLog, partAccessLog)
	got := collectWebAccessLog(7, dedupPaths(d.accessLogs, []string{missing, broken}), d.roots, scope)
	if len(got) != 4 {
		t.Fatalf("expected 4 client findings, got %+v", got)
	}
	for i, it := range got[:2] {
		if it.ClientIP != fmt.Sprintf("192.0.2.%d", i+1) || it.SamplePath != "/missing.jsp" || it.Source != fp ||
			it.RiskLevel != RiskHigh || !strings.Contains(strings.Join(it.RiskReasons, " "), "疑似内存马") {
			t.Errorf("bad finding: %+v", it)
		}
	}
	if got[2].SamplePath != "/unmapped.html" || got[3].SamplePath != "/unmapped" || got[2].RiskLevel != RiskMedium || got[3].RiskLevel != RiskMedium {
		t.Errorf("expected medium-risk non-script findings: %+v", got[2:])
	}
	if items := collectWebAccessLog(7, d.accessLogs, nil, SourceScope{}); len(items) != 0 {
		t.Errorf("reported disk absence without any roots: %+v", items)
	}
	assertMiddlewareLogStatuses(t, tracker, map[string]SourceState{fp: SourceRead, missing: SourceNotFound, broken: SourceHitLimit})
}

func TestCollectWebServerLogsFiltersFileAndLineDates(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Add(-time.Hour)
	old := now.AddDate(0, 0, -10)
	config := middlewareFixture(t, dir, "nginx.conf", "error_log error.txt warn;")
	tomcat := middlewareFixture(t, dir, "tomcat/conf/server.xml", "<Server/>")
	current := middlewareFixture(t, dir, "error.txt",
		old.Format("2006/01/02 15:04:05")+" [error] eval(old line)\n"+
			"stack frame eval(old continuation)\n"+
			now.Format("2006/01/02 15:04:05")+" [error] eval(new line)\n")
	stale := middlewareFixture(t, dir, "stale.log", now.Format(time.RFC3339)+" eval(new timestamp, old file)\n")
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	mid := middlewareFixture(t, dir, "tomcat/logs/catalina.out",
		old.Format("02-Jan-2006 15:04:05.000")+" ERROR 哥斯拉 old log\n"+
			now.Format("02-Jan-2006 15:04:05.000")+" ERROR 哥斯拉 new log\n")
	missing := filepath.Join(dir, "missing.log")
	d := discoverMiddleware([]middlewareConfig{{kind: "nginx", path: config}, {kind: "tomcat", path: tomcat}}, SourceScope{})
	tracker := NewSourceTracker()
	got := collectWebServerLogs(2, d, []string{stale, missing}, nil, tracker.Scope(DimLogAudit, partWebSrvLog))
	if len(got) != 2 || !strings.Contains(got[0].Detail, "new line") || !strings.Contains(got[1].Detail, "new log") ||
		got[0].Time == "" || got[1].Time == "" {
		t.Fatalf("expected one new event per log type: %+v", got)
	}
	assertMiddlewareLogStatuses(t, tracker, map[string]SourceState{current: SourceRead, mid: SourceRead, missing: SourceNotFound})
	if all := collectWebServerLogs(0, d, []string{stale}, nil, SourceScope{}); len(all) != 6 {
		t.Fatalf("without a cutoff expected all 6 matches: %+v", all)
	}
	if empty := collectWebServerLogs(2, middlewareDiscovery{}, nil, nil, SourceScope{}); len(empty) != 0 {
		t.Errorf("expected no events without logs: %+v", empty)
	}
}

func assertMiddlewareLogStatuses(t *testing.T, tracker *SourceTracker, want map[string]SourceState) {
	t.Helper()
	for _, status := range tracker.List() {
		if status.Status != want[status.Source] || status.Detail == "" {
			t.Errorf("unexpected source status: %+v", status)
		}
		delete(want, status.Source)
	}
	if len(want) > 0 {
		t.Errorf("missing source statuses: %v", want)
	}
}
