package middleware

import (
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/model"
)

func TestIISRequestTimesExcludeFailedAndUnrelatedRequests(t *testing.T) {
	log := middlewareFixture(t, t.TempDir(), "iis.log", `#Fields: date time cs-uri-stem cs-uri-query c-ip sc-status
2026-06-18 13:55:34 /example.aspx cmd=test 203.0.113.9 404
2026-06-18 13:55:35 /another.aspx cmd=test 203.0.113.9 200
2026-06-18 13:55:36 /example.aspx cmd=test 203.0.113.9 200
`)
	items := collectWebAccessLog(0, []string{log}, nil, model.SourceScope{}, nil, nil)
	want := time.Date(2026, 6, 18, 13, 55, 36, 0, time.UTC).Unix()
	if len(items) != 1 || !slices.Equal(items[0].IISRequestTimes, []int64{want}) {
		t.Fatalf("unexpected IIS samples: %+v", items)
	}
}

func TestParseCLFCombined(t *testing.T) {
	line := `203.0.113.5 - - [18/Jun/2026:13:55:36 +0800] "GET /admin/login.php?x=1 HTTP/1.1" 404 512 "-" "sqlmap/1.5"`
	h, ok := parseCLF(line)
	if !ok {
		t.Fatal("CLF/Combined 未解析")
	}
	if h.ip != "203.0.113.5" || h.path != "/admin/login.php?x=1" || h.status != "404" || h.ua != "sqlmap/1.5" {
		t.Fatalf("CLF 解析错误: %+v", h)
	}
}

func TestParseIISW3CWideHeader(t *testing.T) {
	fields := "#Fields: " + strings.Repeat("custom ", 32) + "date time c-ip x-forwarded-for cs-uri-stem sc-status"
	data := strings.Repeat("- ", 32) + "2026-06-18\t13:55:36 - 203.0.113.9 /index.html 200"
	h, ok := parseW3C(data, parseW3CFields(fields))
	if !ok || h.ip != "203.0.113.9" || h.path != "/index.html" || h.status != "200" || h.tm != "2026-06-18 13:55:36" {
		t.Fatalf("wide W3C header not parsed: %+v (%v)", h, ok)
	}
}

func TestParseJSONNginx(t *testing.T) {
	line := `{"remote_addr":"198.51.100.7","request":"POST /api/v1/login HTTP/1.1","status":200,"http_user_agent":"curl/8.0","time_iso8601":"2026-06-18T13:55:36+08:00"}`
	h, ok := parseJSONLine(line)
	if !ok {
		t.Fatal("JSON 未解析")
	}
	if h.ip != "198.51.100.7" || h.path != "/api/v1/login" || h.status != "200" || h.ua != "curl/8.0" {
		t.Fatalf("JSON 解析错误: %+v", h)
	}
}

func TestParseIISW3C(t *testing.T) {
	fields := `#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken`
	data := `2026-06-18 13:55:36 192.168.1.10 GET /app/Default.aspx id=1 443 - 203.0.113.9 Mozilla/5.0+(Windows) 200 0 0 15`
	idx := parseW3CFields(fields)
	h, ok := parseW3C(data, idx)
	if !ok {
		t.Fatal("IIS W3C 未解析")
	}
	if h.ip != "203.0.113.9" {
		t.Fatalf("W3C IP 错误(应为 c-ip 而非 s-ip): %q", h.ip)
	}
	if h.path != "/app/Default.aspx?id=1" || h.status != "200" {
		t.Fatalf("W3C path/status 错误: %+v", h)
	}
	if h.ua != "Mozilla/5.0 (Windows)" {
		t.Fatalf("W3C UA(+应转空格)错误: %q", h.ua)
	}
	if h.tm != "2026-06-18 13:55:36" {
		t.Fatalf("W3C 时间错误: %q", h.tm)
	}
}
