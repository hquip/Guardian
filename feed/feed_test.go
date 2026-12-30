package feed

import (
	"strings"
	"testing"
)

func TestIOCLinesFromJSONThreatFox(t *testing.T) {
	js := `{"query_status":"ok","data":[` +
		`{"ioc":"abc.haijing88.com","ioc_type":"domain"},` +
		`{"ioc":"118.107.43.65:5040","ioc_type":"ip:port"},` +
		`{"ioc":"http://evil.test/path","ioc_type":"url"}]}`
	out, err := iocLinesFromJSON([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"abc.haijing88.com", "118.107.43.65", "evil.test"} {
		if !strings.Contains(s, want) {
			t.Fatalf("结果缺少 %q：%q", want, s)
		}
	}
	if strings.Contains(s, ":5040") {
		t.Fatalf("端口未去除：%q", s)
	}
}

func TestNormalizeIOC(t *testing.T) {
	cases := map[string]string{
		"1.2.3.4:443":        "1.2.3.4",
		"http://evil.test/x": "evil.test",
		"  evil.com  ":       "evil.com",
		"deadbeefdeadbeef":   "deadbeefdeadbeef",
	}
	for in, want := range cases {
		if got := normalizeIOC(in); got != want {
			t.Fatalf("normalizeIOC(%q)=%q 期望 %q", in, got, want)
		}
	}
}
