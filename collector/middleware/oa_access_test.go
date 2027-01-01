package middleware

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/model"
)

func TestOAAccessRouteMatching(t *testing.T) {
	for _, tc := range []struct {
		target, status, product string
		score                   int
	}{
		{"/WEAVER/bsh.servlet.BshServlet", "200", "", 70},
		{"/ecology/WEAVER/bsh.servlet.BshServlet", "200", "", 70},
		{"/weaver/bsh.servlet.BshServlet", "404", "", 45},
		{"/weaver/bsh.servlet.BshServlet-backup", "200", "", 0},
		{"/index?next=/weaver/bsh.servlet.BshServlet", "200", "", 0},
		{"/seeyon/ajax.do?method=login", "200", "", 0},
		{"/seeyon/ajax.do?manager=%66ormulaManager", "200", "", 30},
		{"/seeyon/webmail.do?method=doDownloadAtt", "200", "致远", 30},
		{"/seeyon/webmail.do?method=doDownloadAtt", "200", "通达", 0},
		{"/seeyon/autoinstall.do", "200", "", 0},
		{"/uapws/service/example", "200", "", 30},
		{"/uapws/service/" + strings.Repeat("child/", 100), "200", "", 30},
		{strings.Repeat("x", 200) + "/unrelated", "200", "", 0},
		{"/proxy", "200", "", 0},
		{"/proxy", "200", "用友", 20},
		{"/nc_web/Proxy", "200", "", 20},
		{"/general/login_code.php", "200", "", 30},
		{"", "", "", 0},
	} {
		if r, score := matchOAAccess(tc.target, tc.status, tc.product); score != tc.score {
			t.Errorf("%s %s (%s): got %v score %d; want %d", tc.target, tc.status, tc.product, r, score, tc.score)
		}
	}
}

func TestOAAccessInReverseProxyLogs(t *testing.T) {
	base := t.TempDir()
	log := filepath.Join(base, "access.log")
	lines := []string{
		`192.0.2.1 - - [18/Jun/2026:13:55:36 +0800] "GET /weaver/bsh.servlet.BshServlet?token=ignored HTTP/1.1" 200 13`,
		`192.0.2.2 - - [18/Jun/2026:13:55:37 +0800] "GET /general/login_code.php HTTP/1.1" 200 13`,
		`{"remote_addr":"192.0.2.3","request_uri":"/seeyon/ajax.do?method=formulaManager","status":404}`,
		`{"remote_addr":"192.0.2.4","request_uri":"/not-related","status":200}`,
		`#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status`,
		`2026-06-18 13:55:38 192.0.2.5 POST /servlet/~ic/bsh.servlet.BshServlet - 200`,
	}
	if err := os.WriteFile(log, []byte(strings.Join(lines, "\n")), 0600); err != nil {
		t.Fatal(err)
	}
	tracker := model.NewSourceTracker()
	results := collectWebAccessLog(0, []string{log}, nil, tracker.Scope(model.DimWebLog, PartAccessLog), nil, nil)
	if len(results) != 4 {
		t.Fatalf("got %+v", results)
	}
	for _, item := range results {
		high := item.RiskLevel == model.RiskHigh
		if want := item.ClientIP == "192.0.2.1" || item.ClientIP == "192.0.2.5"; high != want {
			t.Errorf("wrong confidence: %+v", item)
		}
		if item.SampleSource != log || strings.Contains(item.SamplePath, "?") {
			t.Errorf("sample path must be redacted and tied to source: %+v", item)
		}
	}
}

func TestOAAccessMalformedLog(t *testing.T) {
	log := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(log, []byte("unrecognized log format"), 0600); err != nil {
		t.Fatal(err)
	}
	tracker := model.NewSourceTracker()
	if hits := ScanOAAccessLog(log, "致远", tracker.Scope(model.DimPersistence, "OA")); len(hits) != 0 {
		t.Fatalf("malformed log produced findings: %+v", hits)
	}
	if statuses := tracker.List(); len(statuses) != 1 || statuses[0].Status != model.SourceUnavailable {
		t.Fatalf("unrecognized log must not be marked read: %+v", statuses)
	}
}

func TestOAAccessReadsRecentTail(t *testing.T) {
	log := filepath.Join(t.TempDir(), "u_ex.log")
	data := "#Fields: date time c-ip cs-uri-stem sc-status\n" +
		"2026-06-18 13:55:37 192.0.2.1 /servlet/~ic/bsh.servlet.BshServlet 200\n" +
		strings.Repeat("2026-06-18 13:55:38 192.0.2.1 /index.html 200\n", 50000) +
		"2026-06-18 13:55:39 192.0.2.1 /service/~aim/bsh.servlet.BshServlet 200\n"
	if err := os.WriteFile(log, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	tracker := model.NewSourceTracker()
	hits := ScanOAAccessLog(log, "用友", tracker.Scope(model.DimPersistence, "OA"))
	if len(hits) != 1 || hits[0].Path != "/service/~aim/bsh.servlet.bshservlet" {
		t.Fatalf("wanted only the recent match: %+v", hits)
	}
	if states := tracker.List(); len(states) != 1 || states[0].Status != model.SourceHitLimit {
		t.Fatalf("wanted truncated source status: %+v", states)
	}
}

func TestOAAccessTailLineBoundary(t *testing.T) {
	const header = "#Fields: date time c-ip cs-uri-stem sc-status\n"
	const row = "2026-06-18 13:55:39 192.0.2.1 /service/~aim/bsh.servlet.BshServlet 200\n"
	tail := row + "#" + strings.Repeat("\n", (2<<20)-len(row)-1)
	for _, tc := range []struct {
		name, prefix string
		want         int
	}{
		{"complete", header, 1},
		{"partial", header + "discard ", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := filepath.Join(t.TempDir(), "u_ex.log")
			if err := os.WriteFile(log, []byte(tc.prefix+tail), 0600); err != nil {
				t.Fatal(err)
			}
			if hits := ScanOAAccessLog(log, "用友", model.SourceScope{}); len(hits) != tc.want {
				t.Fatalf("got %+v, want %d matches", hits, tc.want)
			}
		})
	}
}

func TestOAAccessPreservesMissingDiskSample(t *testing.T) {
	base := t.TempDir()
	log := filepath.Join(base, "access.log")
	row := `192.0.2.1 - - [18/Jun/2026:13:55:36 +0800] "GET /missing.jsp HTTP/1.1" 200 13` + "\n"
	oa := `192.0.2.1 - - [18/Jun/2026:13:55:37 +0800] "GET /weaver/bsh.servlet.BshServlet HTTP/1.1" 200 13` + "\n"
	if err := os.WriteFile(log, []byte(strings.Repeat(row, 3)+oa), 0600); err != nil {
		t.Fatal(err)
	}
	results := collectWebAccessLog(0, []string{log}, []middlewareRoot{{directory: base}}, model.SourceScope{}, nil, nil)
	if len(results) != 1 || results[0].SamplePath != "/missing.jsp" || results[0].SampleSource != log ||
		!strings.Contains(results[0].SampleTime, "13:55:36") ||
		!strings.Contains(strings.Join(results[0].RiskReasons, " "), "bsh.servlet.bshservlet") {
		t.Fatalf("missing URI evidence or OA risk reason lost: %+v", results)
	}
}
