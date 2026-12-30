package ioc

import (
	"strings"
	"testing"

	"guardian/internal/collector"
)

func TestMatchHiddenCommand(t *testing.T) {
	for _, indicator := range []string{"203.0.113.9", "ioc.example", "approved-probe"} {
		contains := func(token string) bool {
			return strings.Contains("approved-probe curl http://169.254.169.254/ --proxy http://ioc.example:80 # 203.0.113.9", token)
		}
		if !matchHiddenCommand(Parse(indicator), contains) {
			t.Errorf("missed hidden indicator %q", indicator)
		}
		if matchHiddenCommand(Set{}, contains) || matchHiddenCommand(Parse("missing.example"), contains) {
			t.Fatal("unexpected hidden match")
		}
	}
}

func TestIPTextBoundaries(t *testing.T) {
	set := Parse("1.2.3.4\n2001:db8::abcd")
	for _, tc := range []struct{ text, want string }{
		{"", ""},
		{"1.2.3.4", "IP 1.2.3.4"},
		{"http://1.2.3.4:8080/", "IP 1.2.3.4"},
		{"src=1.2.3.4,dst=1.2.3.45", "IP 1.2.3.4"},
		{"11.2.3.45", ""},
		{"1.2.3.45", ""},
		{"21.2.3.4", ""},
		{"9.1.2.3.4.0", ""},
		{"src=21.2.3.4,dst=1.2.3.4", "IP 1.2.3.4"},
		{"2001:db8::abcd", "IP 2001:db8::abcd"},
		{"https://[2001:DB8::ABCD]:8443/", "IP 2001:db8::abcd"},
		{"A2001:db8::abcd", ""},
		{"2001:db8::abcdF", ""},
		{"1:2001:db8::abcd", ""},
		{"2001:db8::abcd:1", ""},
	} {
		if got := matchText(set, tc.text); got != tc.want {
			t.Errorf("matchText(%q) = %q, want %q", tc.text, got, tc.want)
		}
	}
}

func TestIOCAndWhitelistRespectIPBoundaries(t *testing.T) {
	set := Parse("1.2.3.4\n2001:db8::abcd")
	res := collector.ScanResult{Processes: []collector.ProcessInfo{
		{Cmdline: "src=1.2.3.4,dst=example", RiskLevel: collector.RiskMedium},
		{Cmdline: "http://11.2.3.45/", RiskLevel: collector.RiskMedium},
		{Cmdline: "https://[2001:DB8::ABCD]:8443/", RiskLevel: collector.RiskMedium},
		{Cmdline: "src=2001:db8::abcde", RiskLevel: collector.RiskMedium},
	}}
	if got := Annotate(&res, set); got != 2 {
		t.Errorf("IOC hits = %d, want 2", got)
	}
	if got := ApplyWhitelist(&res, set); got != 2 {
		t.Errorf("whitelist matches = %d, want 2", got)
	}
	for i, want := range []collector.RiskLevel{collector.RiskInfo, collector.RiskMedium, collector.RiskInfo, collector.RiskMedium} {
		if got := res.Processes[i].RiskLevel; got != want {
			t.Errorf("risk of %q = %q, want %q", res.Processes[i].Cmdline, got, want)
		}
	}
}

// Clone 必须是深拷贝：这是 Web 端 copy-on-write 的前提。若 Clone 只是浅拷贝，
// 对副本 Merge 会写穿到正在被扫描 goroutine 读取的那批 map，导致 fatal error。
func TestCloneIsDeepCopy(t *testing.T) {
	orig := Parse("1.2.3.4\nevil.example\nabcdef1234567890abcdef1234567890\nsuspicious-keyword\n")
	before := orig.Stats()

	clone := orig.Clone()
	clone.Merge(Parse("10.0.0.1\nnew-c2.example\ndeadbeefdeadbeefdeadbeefdeadbeef\nanother-keyword\n"))

	if got := orig.Stats(); got != before {
		t.Errorf("Merge 副本后原集合被改动：%+v -> %+v", before, got)
	}
	if after := clone.Stats(); after.Total <= before.Total {
		t.Errorf("副本未收到并入项：total %d -> %d", before.Total, after.Total)
	}
	// 反向确认：副本新增的条目不能出现在原集合里。
	if _, ok := orig.IPs["10.0.0.1"]; ok {
		t.Error("原集合被写穿：出现了只并入副本的 IP")
	}
}

// 空集合 Clone 后应可直接 Merge，不能 panic（nil map 写入）。
func TestCloneOfEmptySetIsUsable(t *testing.T) {
	var empty Set
	c := empty.Clone()
	c.Merge(Parse("1.2.3.4\n"))
	if _, ok := c.IPs["1.2.3.4"]; !ok {
		t.Fatal("空集合 Clone 后 Merge 未生效")
	}
	if !empty.Empty() {
		t.Fatal("原空集合被改动")
	}
}
