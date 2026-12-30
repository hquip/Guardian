package perimeter

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	burstWindow = 10 * time.Minute
	bytesLimit  = 100_000_000
)

type point struct {
	at    time.Time
	value string
	size  int64
}

type window struct {
	points []point
	next   int
	sizes  int64
	counts map[string]int
	rank   int
}

func (w *window) prune(now time.Time) {
	for w.next < len(w.points) && now.Sub(w.points[w.next].at) > burstWindow {
		p := w.points[w.next]
		w.sizes -= p.size
		if p.value != "" {
			w.counts[p.value]--
			if w.counts[p.value] == 0 {
				delete(w.counts, p.value)
			}
		}
		w.next++
	}
	if w.next == len(w.points) {
		*w = window{}
	} else if w.next > len(w.points)/2 {
		w.points = w.points[:copy(w.points, w.points[w.next:])]
		w.next = 0
	}
}

func (w *window) add(p point) {
	w.prune(p.at)
	w.points = append(w.points, p)
	w.sizes += p.size
	if p.value != "" {
		if w.counts == nil {
			w.counts = make(map[string]int)
		}
		w.counts[p.value]++
	}
}

type ruleKey struct {
	channel, kind, identity string
}

type analysis struct {
	windows  map[ruleKey]*window
	items    [3][]model.EventLogItem
	total    int
	observed map[observation]bool
}

type observation struct {
	channel, user string
	src, dst      netip.Addr
}

func analyze(records []record) ([]model.EventLogItem, bool) {
	sort.SliceStable(records, func(i, j int) bool { return records[i].at.Before(records[j].at) })
	a := analysis{windows: make(map[ruleKey]*window), observed: make(map[observation]bool)}
	for _, r := range records {
		if shared.ScanAborted() {
			break
		}
		before := a.total
		switch r.channel {
		case VPN, Bastion:
			a.authentication(r)
			if r.channel == Bastion {
				a.bastion(r)
			}
		case Firewall:
			a.firewall(r)
		case WAF:
			a.waf(r)
		}
		key := observation{r.channel, r.user, r.src, r.dst}
		if a.total == before && !a.observed[key] {
			a.emit(r, 0, "边界日志记录", "")
		}
		a.observed[key] = true
	}
	var out []model.EventLogItem
	for j := len(a.items) - 1; j >= 0; j-- {
		items := a.items[j]
		if remain := maxFindings - len(out); len(items) > remain {
			items = items[:remain]
		}
		out = append(out, items...)
	}
	return out, a.total > len(out)
}

func (a *analysis) series(r record, kind, identity string) *window {
	key := ruleKey{r.channel, kind, identity}
	w := a.windows[key]
	if w == nil {
		w = new(window)
		a.windows[key] = w
	}
	return w
}

func (a *analysis) emit(r record, score int, category, reason string) {
	var risk shared.RiskAccumulator
	risk.Add(score, reason)
	level, score, reasons := risk.Result()
	rank := 0
	switch level {
	case model.RiskHigh:
		rank = 2
	case model.RiskMedium:
		rank = 1
	}
	a.total++
	if len(a.items[rank]) >= maxFindings {
		return
	}
	detail := fmt.Sprintf("src=%s dst=%s user=%q", ipLabel(r.src), ipLabel(r.dst), r.user)
	detail += fmt.Sprintf(" source=%q", clean(r.device))
	if r.port > 0 {
		detail += fmt.Sprintf(" dpt=%d", r.port)
	}
	if r.target != "" && r.target != ipLabel(r.dst) {
		detail += fmt.Sprintf(" target=%q", r.target)
	}
	at := ""
	if !r.at.IsZero() {
		at = r.at.Format(time.RFC3339Nano)
	}
	a.items[rank] = append(a.items[rank], model.EventLogItem{Time: at, Channel: r.channel, Category: category,
		Detail: detail, RiskLevel: level, RiskScore: score, RiskReasons: reasons})
}

func clean(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= 256 {
			break
		}
		if !unicode.IsControl(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func ipLabel(ip netip.Addr) string {
	if ip.IsValid() {
		return ip.String()
	}
	return "-"
}

// EventIdentity returns the normalized endpoints and account of an imported event.
func EventIdentity(e model.EventLogItem) (src, dst netip.Addr, user string) {
	if !IsChannel(e.Channel) {
		return
	}
	first, rest, ok := strings.Cut(e.Detail, " ")
	if !ok || !strings.HasPrefix(first, "src=") {
		return
	}
	second, rest, ok := strings.Cut(rest, " ")
	if !ok || !strings.HasPrefix(second, "dst=") || !strings.HasPrefix(rest, "user=") {
		return
	}
	src, dst = ipAddress(first[4:]), ipAddress(second[4:])
	if q, err := strconv.QuotedPrefix(rest[5:]); err == nil {
		user, _ = strconv.Unquote(q)
	}
	return
}

func (a *analysis) burst(r record, w *window, n, medium, high int, category, unit string) {
	score := 0
	if n >= medium {
		score = 45
	}
	if high > 0 && n >= high {
		score = 80
	}
	if score > w.rank {
		a.emit(r, score, category, fmt.Sprintf("10 分钟内观察到 %d %s", n, unit))
	}
	w.rank = score
}

func (a *analysis) authentication(r record) {
	if r.at.IsZero() || !r.failure && !r.login {
		return
	}
	if r.failure && (r.src.IsValid() || r.user != "") {
		w := a.series(r, "failure", ipLabel(r.src)+"\x00"+r.user)
		w.add(point{at: r.at})
		a.burst(r, w, len(w.points)-w.next, 5, 15, "认证爆破", "次相同来源与账号的失败认证")
	}
	if !r.login {
		return
	}
	if r.src.IsValid() || r.user != "" {
		w := a.series(r, "failure", ipLabel(r.src)+"\x00"+r.user)
		w.prune(r.at)
		if len(w.points)-w.next >= 5 {
			a.emit(r, 85, "爆破后登录成功", "相同来源与账号在 10 分钟内多次认证失败后登录成功")
		}
	}
	if r.channel == VPN && r.user != "" && r.src.IsValid() {
		w := a.series(r, "vpn IPs", r.user)
		w.add(point{at: r.at, value: r.src.String()})
		if len(w.counts) >= 2 && w.rank == 0 {
			a.emit(r, 80, "VPN 账号短时多来源登录", "同一账号在 10 分钟内从不同来源 IP 登录；核实是否为正常网络切换")
			w.rank = 80
		} else if len(w.counts) < 2 {
			w.rank = 0
		}
	}
}

func (a *analysis) bastion(r record) {
	if r.commandRisk != "" {
		a.emit(r, 85, "堡垒机高风险命令", "命中高风险命令模式："+r.commandRisk)
	}
	if r.change {
		a.emit(r, 80, "堡垒机权限或资产策略变更", "审计记录显示权限、角色或资产策略变更")
	}
	if r.user != "" && r.target != "" && !r.failure && !r.at.IsZero() {
		w := a.series(r, "targets", r.user)
		w.add(point{at: r.at, value: r.target})
		a.burst(r, w, len(w.counts), 5, 10, "堡垒机横向访问", "个同一账号访问过的目标")
	}
	if r.transfer {
		a.volume(r, "堡垒机大批量文件传输", r.user, 70)
	}
}

func (a *analysis) volume(r record, category, identity string, score int) {
	if r.bytes >= bytesLimit {
		a.emit(r, score, category, fmt.Sprintf("单条记录传输 %d 字节", r.bytes))
		return
	}
	if r.at.IsZero() || identity == "" || r.bytes <= 0 {
		return
	}
	w := a.series(r, category, identity)
	w.add(point{at: r.at, size: r.bytes})
	if w.sizes >= bytesLimit {
		if w.rank == 0 {
			a.emit(r, score, category, fmt.Sprintf("10 分钟内累计传输 %d 字节", w.sizes))
		}
		w.rank = score
	} else {
		w.rank = 0
	}
}

func (a *analysis) firewall(r record) {
	if r.threat {
		a.emit(r, 85, "防火墙高危威胁告警", "IPS、UTM 或威胁日志记录为高危")
	}
	if r.change {
		a.emit(r, 85, "防火墙策略变更", "审计记录显示防火墙规则或安全策略被修改")
	}
	if r.allowed && r.inbound && IsExternal(r.src) {
		switch r.port {
		case 3389, 445, 5985:
			a.emit(r, 75, "公网入站访问高风险管理端口", "防火墙放行来自公网的管理端口连接")
		}
	}
	if r.allowed && r.outbound {
		if IsExternal(r.dst) {
			switch r.port {
			case 4444, 5555, 14444, 3333, 6667, 9001, 9050:
				a.emit(r, 75, "出站访问可疑端口", "出站目的端口常用于 C2 或挖矿流量；核实连接用途")
			}
		}
		identity := ""
		if r.src.IsValid() {
			identity = r.src.String()
		}
		a.volume(r, "防火墙大流量出站", identity, 85)
	}
	if r.at.IsZero() || !r.src.IsValid() || !r.dst.IsValid() || r.port <= 0 {
		return
	}
	if r.blocked || r.inbound && IsExternal(r.src) {
		port := strconv.Itoa(r.port)
		vertical := a.series(r, "vertical", r.src.String()+"\x00"+r.dst.String())
		vertical.add(point{at: r.at, value: port})
		a.burst(r, vertical, len(vertical.counts), 10, 20, "防火墙端口扫描", "个不同目标端口")
		horizontal := a.series(r, "horizontal", r.src.String()+"\x00"+port)
		horizontal.add(point{at: r.at, value: r.dst.String()})
		a.burst(r, horizontal, len(horizontal.counts), 10, 20, "防火墙横向扫描", "个不同目标地址")
	}
}

func (a *analysis) waf(r record) {
	if r.attack && r.allowed {
		a.emit(r, 90, "WAF 命中攻击但未拦截", "请求命中攻击规则，WAF 仅记录、监控或放行")
	}
	if r.at.IsZero() || !r.src.IsValid() {
		return
	}
	if r.attack && r.threat && r.blocked {
		w := a.series(r, "blocked attacks", r.src.String())
		w.add(point{at: r.at})
		a.burst(r, w, len(w.points)-w.next, 5, 0, "WAF 高频拦截高危攻击", "次同一来源的高危攻击拦截")
	}
	if r.scanner {
		w := a.series(r, "scanners", r.src.String())
		w.add(point{at: r.at})
		a.burst(r, w, len(w.points)-w.next, 10, 30, "WAF 自动扫描器突发", "次同一来源的扫描器请求")
	}
}
