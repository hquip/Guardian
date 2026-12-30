package middleware

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

const webFloodMaxKeys = 120000

type webFloodBucket struct {
	hits, failures int
	clients        map[netip.Addr]int
	routes         map[string]*webFloodRoute
}

type webFloodRoute struct {
	hits    int
	clients map[netip.Addr]struct{}
}

type webFloodKey struct {
	host   string
	minute int64
}

type webFlood struct {
	minutes map[webFloodKey]*webFloodBucket
	keys    int
	limited bool
}

func webLogTime(value string) (time.Time, bool) {
	if t, ok := shared.ParseFlexTime(value); ok {
		return t, true
	}
	seconds, fraction, decimal := strings.Cut(value, ".")
	if len(seconds) == 10 {
		if decimal && (fraction == "" || strings.Trim(fraction, "0123456789") != "") {
			return time.Time{}, false
		}
		if n, err := strconv.ParseInt(seconds, 10, 64); err == nil && n > 0 {
			return time.Unix(n, 0), true
		}
	}
	return time.Time{}, false
}

func (f *webFlood) add(t time.Time, h webHit) {
	ip, err := netip.ParseAddr(h.ip)
	if err != nil {
		return
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() && !ip.IsLoopback() {
		return
	}
	key := webFloodKey{host: h.host, minute: t.Unix() / 60}
	b := f.minutes[key]
	if b == nil {
		if !f.reserveKey() {
			return
		}
		if f.minutes == nil {
			f.minutes = make(map[webFloodKey]*webFloodBucket)
		}
		b = &webFloodBucket{clients: make(map[netip.Addr]int), routes: make(map[string]*webFloodRoute)}
		f.minutes[key] = b
	}
	b.hits++
	switch h.status {
	case "500", "502", "503", "504":
		b.failures++
	}
	if b.clients[ip] > 0 || f.reserveKey() {
		b.clients[ip]++
	}
	uri, _, _ := strings.Cut(h.path, "?")
	if len(uri) == 0 || len(uri) > 512 || uri[0] != '/' {
		return
	}
	r := b.routes[uri]
	if r == nil {
		if !f.reserveKey() {
			return
		}
		r = &webFloodRoute{clients: make(map[netip.Addr]struct{})}
		b.routes[uri] = r
	}
	r.hits++
	if _, ok := r.clients[ip]; !ok && f.reserveKey() {
		r.clients[ip] = struct{}{}
	}
}

func (f *webFlood) reserveKey() bool {
	if f.keys >= webFloodMaxKeys {
		f.limited = true
		return false
	}
	f.keys++
	return true
}

func (f webFlood) findings(file string) []model.WebLogItem {
	var out []model.WebLogItem
	for k, b := range f.minutes {
		if b.hits < 600 {
			continue
		}
		var peak int
		var client string
		for ip, n := range b.clients {
			if n > peak || n == peak && ip.String() < client {
				client, peak = ip.String(), n
			}
		}
		var hot string
		var hotHits int
		for uri, r := range b.routes {
			if r.hits*2 >= b.hits && len(r.clients) >= 30 &&
				(r.hits > hotHits || r.hits == hotHits && uri < hot) {
				hot, hotHits = uri, r.hits
			}
		}
		var reason string
		score := 0
		exhausted := b.failures >= 60 && b.failures*5 >= b.hits
		switch {
		case b.hits >= 1000 && hot != "" && exhausted:
			reason = fmt.Sprintf("分布式请求集中于 %q（%d 次，%d 个来源），伴随 5xx 错误激增", hot, hotHits, len(b.routes[hot].clients))
			score = 85
			client = ""
		case peak >= 600 && peak*2 >= b.hits:
			reason = fmt.Sprintf("单来源每分钟 %d 个请求", peak)
			score = 45
			if exhausted || peak >= 2400 {
				score = 80
			}
		default:
			continue
		}
		tm := time.Unix(k.minute*60, 0).UTC().Format(time.RFC3339)
		reason = fmt.Sprintf("%s%s；%s，每分钟 %d 个请求 / %d 个来源 / %d 个 5xx，单来源峰值 %d",
			shared.WebFloodReasonPrefix, reason, tm, b.hits, len(b.clients), b.failures, peak)
		if k.host != "" {
			reason += fmt.Sprintf("；站点 %q", k.host)
		}
		var risk shared.RiskAccumulator
		risk.Add(score, reason)
		level, score, reasons := risk.Result()
		out = append(out, model.WebLogItem{
			Source: file, ClientIP: client, Hits: b.hits, SampleTime: tm, SampleSource: file, LastTime: tm,
			RiskLevel: level, RiskScore: score, RiskReasons: reasons,
		})
	}
	return out
}
