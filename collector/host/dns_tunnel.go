package host

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"guardian/collector/shared"
	"guardian/model"
)

const PartDNSTunnel = "DNS 隧道检测"

var dnsTunnelTools = []string{"iodine", "iodined", "dnscat", "dnscat2", "dns2tcp", "dns2tcpc", "dns2tcpd", "godoh", "ozymandns"}

var dnsQueryPaths = []string{
	"/var/log/dnsmasq.log", "/var/log/named/query.log", "/var/log/bind9/query.log", "/var/log/syslog", "/var/log/messages",
}

var (
	dnsSyslogTime = `(?:[A-Z][a-z]{2} +[0-9]{1,2} [0-9:]{8}|[0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]+)`
	dnsmasqQuery  = regexp.MustCompile(`^(?:(` + dnsSyslogTime + `) +(?:[^ ]+ +)?)?dnsmasq(?:\[[0-9]+\])?: +(?:[0-9]+ +[^ ]+ +)?query\[([A-Z0-9]+)\] +([^ ]+) +from +[^ ]+\s*$`)
	namedQuery    = regexp.MustCompile(`^(?:(` + dnsSyslogTime + `) +(?:[^ ]+ +)?named(?:\[[0-9]+\])?: +|([0-9]{1,2}-[A-Z][a-z]{2}-[0-9]{4} [0-9:]{8}(?:\.[0-9]+)?) +)(?:queries: +)?(?:info: +)?client +(?:@\S+ +)?\S+ +(?:\([^)]*\): +)?(?:view [^:]+: +)?query: +([^ ]+) +IN +([A-Z0-9]+)(?:\s|$)`)
)

func parseDNSQuery(line string, now time.Time) (string, string, time.Time, bool) {
	if m := dnsmasqQuery.FindStringSubmatch(line); m != nil {
		return m[3], m[2], dnsQueryTime(m[1], now), true
	}
	if m := namedQuery.FindStringSubmatch(line); m != nil {
		return m[3], m[4], dnsQueryTime(m[1]+m[2], now), true
	}
	return "", "", time.Time{}, false
}

func dnsQueryTime(raw string, now time.Time) time.Time {
	for _, layout := range []string{time.RFC3339Nano, "2-Jan-2006 15:04:05"} {
		if t, err := time.ParseInLocation(layout, raw, now.Location()); err == nil {
			return t
		}
	}
	if t, err := time.Parse("Jan _2 15:04:05", raw); err == nil {
		t = time.Date(now.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, now.Location())
		if t.After(now.Add(24 * time.Hour)) {
			t = t.AddDate(-1, 0, 0)
		}
		return t
	}
	return time.Time{}
}

func benignDNSName(name string) bool {
	for label := range strings.SplitSeq(name, ".") {
		switch label {
		case "_dmarc", "_domainkey", "_spf":
			return true
		}
	}
	for _, suffix := range []string{
		"in-addr.arpa", "ip6.arpa", "cloudfront.net", "akamaiedge.net", "edgekey.net", "edgesuite.net",
		"akamaized.net", "fastly.net", "fastlylb.net", "googleusercontent.com", "amazonaws.com",
		"azureedge.net", "trafficmanager.net", "cloudapp.azure.com",
	} {
		if name == suffix || strings.HasSuffix(name, "."+suffix) {
			return true
		}
	}
	return false
}

func dnsLabelEntropy(label string) float64 {
	var counts [128]int
	for i := range len(label) {
		counts[label[i]]++
	}
	var entropy float64
	for _, n := range counts {
		if n > 0 {
			p := float64(n) / float64(len(label))
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

type dnsTunnelGroup struct {
	subdomains map[string]bool
	unusual    int
	latest     time.Time
}

func observeDNSQuery(groups map[string]*dnsTunnelGroup, name, qtype string, ts time.Time) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if len(name) > 253 || benignDNSName(name) {
		return true
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return true
		}
		for i := range len(label) {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return true
			}
		}
	}
	base, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil || base == name {
		return true
	}
	sub := strings.TrimSuffix(name, "."+base)
	highSignal := len(name) >= 100
	for label := range strings.SplitSeq(sub, ".") {
		if len(label) >= 24 && dnsLabelEntropy(label) >= 3.6 {
			highSignal = true
			break
		}
	}
	if !highSignal {
		return true
	}
	g := groups[base]
	if g == nil {
		if len(groups) >= 4096 {
			return false
		}
		g = &dnsTunnelGroup{subdomains: make(map[string]bool)}
		groups[base] = g
	}
	if ts.After(g.latest) {
		g.latest = ts
	}
	unusual := qtype == "TXT" || qtype == "NULL" || qtype == "CNAME" || qtype == "MX"
	if old, ok := g.subdomains[sub]; ok {
		if unusual && !old {
			g.subdomains[sub] = true
			g.unusual++
		}
		return true
	}
	if len(g.subdomains) >= 256 {
		return false
	}
	g.subdomains[sub] = unusual
	if unusual {
		g.unusual++
	}
	return true
}

func CollectDNSTunnelLogs(days int) []model.EventLogItem {
	return collectDNSTunnelLogs(dnsQueryPaths, shared.EffectiveDays(days, 0), time.Now(), shared.SourceFor(model.DimLogAudit, PartDNSTunnel))
}

func collectDNSTunnelLogs(paths []string, days int, now time.Time, scope model.SourceScope) []model.EventLogItem {
	var cutoff time.Time
	if days > 0 {
		cutoff = now.AddDate(0, 0, -days)
	}
	groups := make(map[string]*dnsTunnelGroup)
	for _, path := range paths {
		if shared.ScanAborted() {
			break
		}
		readDNSQueryLog(path, scope, func(line string) (bool, bool) {
			name, qtype, ts, ok := parseDNSQuery(line, now)
			if !ok || !ts.IsZero() && ts.Before(cutoff) {
				return false, true
			}
			return true, observeDNSQuery(groups, name, qtype, ts)
		})
	}
	var out []model.EventLogItem
	for _, base := range slices.Sorted(maps.Keys(groups)) {
		g := groups[base]
		var r shared.RiskAccumulator
		r.Add(35, "超长查询域名或高 Shannon 熵的长标签")
		if len(g.subdomains) >= 20 {
			r.Add(30, "同一可注册域下出现至少 20 个不同的异常子域")
		}
		if g.unusual > 0 {
			r.Add(5, "涉及 TXT/NULL/CNAME/MX 查询")
		}
		item := model.EventLogItem{
			Channel: PartDNSTunnel, Category: "疑似 DNS 隧道",
			Detail: fmt.Sprintf("%s：%d 个异常子域，%d 个涉及 TXT/NULL/CNAME/MX", base, len(g.subdomains), g.unusual),
		}
		if !g.latest.IsZero() {
			item.Time = shared.FmtTime(g.latest)
		}
		item.RiskLevel, item.RiskScore, item.RiskReasons = r.Result()
		out = append(out, item)
	}
	return out
}

func readDNSQueryLog(path string, scope model.SourceScope, visit func(string) (matched, retained bool)) {
	const maxRead = 8 << 20
	count := 0
	limited := false
	err := func() error {
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("DNS 查询日志不是普通文件")
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		off := max(int64(0), info.Size()-maxRead)
		if off > 0 {
			limited = true
			if _, err := f.Seek(off-1, io.SeekStart); err != nil {
				return err
			}
		}
		reader := bufio.NewReader(io.LimitReader(f, min(info.Size(), maxRead+1)))
		first := off > 0
		for {
			if shared.ScanAborted() {
				limited = true
				return nil
			}
			line, err := reader.ReadSlice('\n')
			if errors.Is(err, bufio.ErrBufferFull) {
				limited, first = true, true
				continue
			}
			if (err == nil || errors.Is(err, io.EOF)) && !first && len(line) > 0 {
				matched, retained := visit(strings.TrimSpace(string(line)))
				if matched {
					count++
				}
				limited = limited || !retained
			}
			first = false
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return err
			}
		}
	}()
	if err != nil {
		if !scope.RecordFileErr(path, err, "") {
			scope.Unavailable(path, err.Error())
		}
	} else if limited {
		scope.HitLimit(path, count, "DNS 日志读取未完成或达到采样上限")
	} else {
		scope.Read(path, count, "已识别的 DNS 查询")
	}
}
