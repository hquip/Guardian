package middleware

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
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
	log(1, "192.0.2.1", "/missing.jsp", "200", now.Add(-time.Minute))
	log(1, "192.0.2.1", "/missing.jsp", "200", now)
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
	d := discoverMiddleware([]middlewareConfig{{kind: "nginx", path: config}}, model.SourceScope{})
	tracker := model.NewSourceTracker()
	scope := tracker.Scope(model.DimWebLog, PartAccessLog)
	got := collectWebAccessLog(7, shared.DedupPaths(d.accessLogs, []string{missing, broken}), d.roots, scope, d.AccessLogRoots, d.accessLogHosts)
	if len(got) != 4 {
		t.Fatalf("expected 4 client findings, got %+v", got)
	}
	for i, it := range got[:2] {
		if it.ClientIP != fmt.Sprintf("192.0.2.%d", i+1) || it.SamplePath != "/missing.jsp" || it.Source != fp ||
			it.RiskLevel != model.RiskHigh || !strings.Contains(strings.Join(it.RiskReasons, " "), "疑似内存马") {
			t.Errorf("bad finding: %+v", it)
		}
	}
	if want := now.Format("02/Jan/2006:15:04:05 -0700"); got[0].SampleTime != want {
		t.Errorf("repeat request sample time = %q, want %q", got[0].SampleTime, want)
	}
	if got[2].SamplePath != "/unmapped.html" || got[3].SamplePath != "/unmapped" || got[2].RiskLevel != model.RiskMedium || got[3].RiskLevel != model.RiskMedium {
		t.Errorf("expected medium-risk non-script findings: %+v", got[2:])
	}
	if items := collectWebAccessLog(7, d.accessLogs, nil, model.SourceScope{}, nil, nil); len(items) != 0 {
		t.Errorf("reported disk absence without any roots: %+v", items)
	}
	assertMiddlewareLogStatuses(t, tracker, map[string]model.SourceState{fp: model.SourceRead, missing: model.SourceNotFound, broken: model.SourceHitLimit})
}

func TestCollectWebServerLogsFiltersFileAndLineDates(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Add(-time.Hour)
	old := now.AddDate(0, 0, -10)
	config := middlewareFixture(t, dir, "nginx.conf", "error_log error.txt warn;")
	tomcat := middlewareFixture(t, dir, "tomcat/conf/server.xml", "<Server/>")
	current := middlewareFixture(t, dir, "error.txt",
		"eval(undated preamble)\n"+old.Format("2006/01/02 15:04:05")+" [error] eval(old line)\n"+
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
	undated := middlewareFixture(t, dir, "undated.log", "eval(no dated lines)\n")
	d := discoverMiddleware([]middlewareConfig{{kind: "nginx", path: config}, {kind: "tomcat", path: tomcat}}, model.SourceScope{})
	tracker := model.NewSourceTracker()
	got := collectWebServerLogs(2, d, []string{stale, missing, undated}, nil, tracker.Scope(model.DimLogAudit, PartServerLog))
	if len(got) != 2 || !strings.Contains(got[0].Detail, "new line") || !strings.Contains(got[1].Detail, "new log") ||
		got[0].Time == "" || got[1].Time == "" {
		t.Fatalf("expected one new event per log type: %+v", got)
	}
	assertMiddlewareLogStatuses(t, tracker, map[string]model.SourceState{current: model.SourceRead, mid: model.SourceRead, missing: model.SourceNotFound, undated: model.SourceRead})
	if all := collectWebServerLogs(0, d, []string{stale, undated}, nil, model.SourceScope{}); len(all) != 8 {
		t.Fatalf("without a cutoff expected all 8 matches: %+v", all)
	}
	if empty := collectWebServerLogs(2, middlewareDiscovery{}, nil, nil, model.SourceScope{}); len(empty) != 0 {
		t.Errorf("expected no events without logs: %+v", empty)
	}
}

func TestCollectWebServerLogsFiltersIISFailedRequestTraceDates(t *testing.T) {
	recent := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	event := func(timestamp, marker string) string {
		return fmt.Sprintf("<Event>\n<System><TimeCreated SystemTime=\"%s\"/></System>\n<EventData><Data>eval(%s)</Data></EventData>\n</Event>\n", timestamp, marker)
	}
	trace := middlewareFixture(t, t.TempDir(), "fr000001.xml",
		"<failedRequest>\n"+event("invalid", "invalid trace")+
			event(recent.Format("2006-01-02T15:04:05.000000000Z"), "recent trace")+
			event(recent.Format(time.RFC3339Nano), "duplicate recent trace")+
			event(recent.AddDate(0, 0, -2).Format(time.RFC3339Nano), "old trace")+"</failedRequest>\n")
	d := middlewareDiscovery{errorLogs: []string{trace}}
	got := collectWebServerLogs(1, d, nil, nil, model.SourceScope{})
	if len(got) != 1 || !strings.Contains(got[0].Detail, "recent trace") || got[0].Time != recent.Format(time.RFC3339) {
		t.Fatalf("expected only the recent IIS trace event with its timestamp: %+v", got)
	}
	if all := collectWebServerLogs(0, d, nil, nil, model.SourceScope{}); len(all) != 1 {
		t.Fatalf("without a cutoff expected one finding for the IIS trace: %+v", all)
	}
}

func TestCollectWebServerLogsReportsStrongestMatchPerIISFailedRequest(t *testing.T) {
	dir := t.TempDir()
	header := "\ufeff<?xml version=\"1.0\"?>\n<failedRequest statusCode=\"404\">\n"
	first := middlewareFixture(t, dir, "W3SVC1/fr000001.xml", header+
		"<Event><Data>eval(first match)</Data></Event>\n"+
		"<Event><Data>eval(/tmp/strongest match)</Data></Event>\n"+
		"<Event><Data>eval(last match)</Data></Event>\n</failedRequest>\n")
	second := middlewareFixture(t, dir, "W3SVC2/fr000001.xml", header+
		"<Event><Data>eval(second trace)</Data></Event>\n</failedRequest>\n")
	clean := middlewareFixture(t, dir, "fr000002.xml", header+
		"<Event><Data>ordinary 404</Data></Event>\n</failedRequest>\n")
	broken := middlewareFixture(t, dir, "fr000003.xml", header+
		strings.Repeat("x", 1024*1024)+"\n</failedRequest>\n")
	tracker := model.NewSourceTracker()
	got := collectWebServerLogs(0, middlewareDiscovery{errorLogs: []string{first, second, clean, broken}},
		nil, nil, tracker.Scope(model.DimLogAudit, PartServerLog))
	if len(got) != 2 || got[0].RiskScore <= got[1].RiskScore ||
		!strings.Contains(got[0].Detail, "/tmp/strongest match") || !strings.Contains(got[1].Detail, "second trace") {
		t.Fatalf("expected the strongest finding from each matching trace: %+v", got)
	}
	assertMiddlewareLogStatuses(t, tracker, map[string]model.SourceState{
		first: model.SourceRead, second: model.SourceRead, clean: model.SourceRead, broken: model.SourceHitLimit, "middleware": model.SourceNotFound,
	})
}

func TestWebAccessLogCorrelatesSharedLogByHost(t *testing.T) {
	for _, tc := range []struct {
		kind, name, config string
	}{
		{"nginx", "nginx.conf", `http { access_log shared.log;
			server { server_name a.test; root one; }
			server { server_name b.test; root two; } }`},
		{"apache", "httpd.conf", `
			<VirtualHost *:80>
			ServerName a.test:80
			DocumentRoot one
			CustomLog shared.log combined
			</VirtualHost>
			<VirtualHost *:80>
			ServerName primary.test
			ServerAlias b.test
			DocumentRoot two
			CustomLog shared.log combined
			</VirtualHost>`},
		{"tomcat", "server.xml", `<Server><Service><Engine>
			<Valve className="org.apache.catalina.valves.AccessLogValve" directory="." prefix="shared" suffix=".log"/>
			<Host name="a.test" appBase="one"/><Host name="b.test" appBase="two"/>
			</Engine></Service></Server>`},
		{"iis", "applicationHost.config", `<configuration><system.applicationHost><sites>
			<siteDefaults><logFile directory="."/></siteDefaults>
			<site name="A" id="1"><bindings><binding bindingInformation="*:80:a.test"/></bindings>
			  <application path="/"><virtualDirectory path="/" physicalPath="one"/></application></site>
			<site name="B" id="2"><bindings><binding bindingInformation="*:80:b.test"/></bindings>
			  <application path="/"><virtualDirectory path="/" physicalPath="two"/></application></site>
			</sites></system.applicationHost></configuration>`},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			dir := t.TempDir()
			cfg := middlewareFixture(t, dir, tc.name, tc.config)
			middlewareFixture(t, dir, "one/shared.jsp", "")
			middlewareFixture(t, dir, "two/control.jsp", "")
			line := func(host, ip, uri string) string {
				if host != "" {
					host += " "
				}
				return fmt.Sprintf("%s%s - - [01/Jan/2026:00:00:00 +0000] \"GET %s HTTP/1.1\" 200 12\n", host, ip, uri)
			}
			log := middlewareFixture(t, dir, "shared.log",
				strings.Repeat(line("A.TEST:80", "192.0.2.1", "/shared.jsp"), 3)+
					strings.Repeat(line("B.TEST:80", "192.0.2.2", "/shared.jsp"), 3)+
					strings.Repeat(line("", "192.0.2.3", "/shared.jsp"), 3)+
					strings.Repeat(line("other.test", "192.0.2.4", "/shared.jsp"), 3)+
					strings.Repeat(line("a.test", "192.0.2.5", "/split.jsp"), 2)+
					strings.Repeat(line("b.test", "192.0.2.5", "/split.jsp"), 2))
			d := discoverMiddleware([]middlewareConfig{{kind: tc.kind, path: cfg}}, model.SourceScope{})
			got := collectWebAccessLog(0, d.accessLogs, d.roots, model.SourceScope{}, d.AccessLogRoots, d.accessLogHosts)
			if len(got) != 1 || got[0].ClientIP != "192.0.2.2" || got[0].Source != log || got[0].SamplePath != "/shared.jsp" {
				t.Fatalf("expected only site B finding, got %+v (bindings %+v)", got, d.accessLogHosts)
			}
		})
	}
}

func TestWebAccessLogHostFields(t *testing.T) {
	for _, key := range []string{"host", "http_host", "server_name", "vhost"} {
		h, ok := parseJSONLine(fmt.Sprintf(`{"remote_addr":"192.0.2.1","%s":"EXAMPLE.TEST.:8080","uri":"/test.jsp","status":200}`, key))
		if !ok || h.host != "example.test" {
			t.Errorf("JSON %s: %+v", key, h)
		}
	}
	idx := parseW3CFields("#Fields: c-ip cs-uri-stem sc-status cs-host s-sitename")
	for _, tc := range []struct{ fields, host string }{
		{"EXAMPLE.TEST:8080 W3SVC2", "example.test"}, {"- W3SVC2", "w3svc2"}, {"- -", ""},
	} {
		h, ok := parseW3C("192.0.2.1 /test.jsp 200 "+tc.fields, idx)
		if !ok || h.host != tc.host {
			t.Errorf("W3C %q: %+v", tc.fields, h)
		}
	}
}

func TestCollectWebAccessLogUsesSiteRootsAndPerLogCounts(t *testing.T) {
	for _, tc := range []struct{ kind, config, contents string }{
		{"nginx", "nginx.conf", `
			http { server { root one; access_log one.log; include common.conf; }
			       server { root two; access_log two.log; include common.conf; } }
		`},
		{"apache", "httpd.conf", `
			<VirtualHost *:80>
				DocumentRoot one
				CustomLog one.log combined
			</VirtualHost>
			<VirtualHost *:80>
				DocumentRoot two
				CustomLog two.log combined
			</VirtualHost>
		`},
		{"tomcat", "server.xml", `
			<Server><Service><Engine>
			 <Host appBase="one"><Valve className="org.apache.catalina.valves.AccessLogValve" directory="." prefix="one" suffix=".log"/></Host>
			 <Host appBase="two"><Valve className="org.apache.catalina.valves.AccessLogValve" directory="." prefix="two" suffix=".log"/></Host>
			</Engine></Service></Server>
		`},
		{"iis", "applicationHost.config", `
			<configuration><system.applicationHost><sites>
			 <siteDefaults><logFile directory="."/></siteDefaults>
			 <site id="1"><application path="/"><virtualDirectory path="/" physicalPath="one"/></application></site>
			 <site id="2"><application path="/"><virtualDirectory path="/" physicalPath="two"/></application></site>
			</sites></system.applicationHost></configuration>
		`},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			dir := t.TempDir()
			cfg := middlewareFixture(t, dir, tc.config, tc.contents)
			middlewareFixture(t, dir, "one/index.jsp", "")
			middlewareFixture(t, dir, "two/site.jsp", "")
			middlewareFixture(t, dir, "common.conf", "location /assets/ { alias assets; }")
			line := func(ip, uri string) string {
				return fmt.Sprintf("%s - - [01/Jan/2026:00:00:00 +0000] \"GET %s HTTP/1.1\" 200 12\n", ip, uri)
			}
			one, two := "one.log", "two.log"
			if tc.kind == "iis" {
				one, two = "W3SVC1/u_ex.log", "W3SVC2/u_ex.log"
			}
			first := middlewareFixture(t, dir, one,
				strings.Repeat(line("192.0.2.1", "/site.jsp"), 3)+strings.Repeat(line("192.0.2.3", "/split.jsp"), 2))
			second := middlewareFixture(t, dir, two,
				strings.Repeat(line("192.0.2.2", "/site.jsp"), 3)+strings.Repeat(line("192.0.2.3", "/split.jsp"), 2))
			d := discoverMiddleware([]middlewareConfig{{kind: tc.kind, path: cfg}}, model.SourceScope{})
			if tc.kind == "nginx" {
				for _, log := range []string{first, second} {
					if !slices.Contains(d.AccessLogRoots[webLogPathKey(log)], middlewareRoot{filepath.Join(dir, "assets"), "/assets"}) {
						t.Errorf("shared include roots missing from %s: %v", log, d.AccessLogRoots)
					}
				}
			}
			got := collectWebAccessLog(0, d.accessLogs, d.roots, model.SourceScope{}, d.AccessLogRoots, d.accessLogHosts)
			if len(got) != 1 || got[0].ClientIP != "192.0.2.1" || got[0].Source != first || got[0].SamplePath != "/site.jsp" {
				t.Fatalf("expected only the first site's missing path: %+v", got)
			}
			if got := collectWebAccessLog(0, []string{first, second}, d.roots, model.SourceScope{}, nil, nil); len(got) != 0 {
				t.Fatalf("unbound files should use shared roots but must not pool counts: %+v", got)
			}
		})
	}
}

func assertMiddlewareLogStatuses(t *testing.T, tracker *model.SourceTracker, want map[string]model.SourceState) {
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
