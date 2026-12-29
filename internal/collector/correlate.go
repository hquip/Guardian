package collector

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	correlationWindow = 24 * time.Hour
	minBruteFailures  = 5
)

type loginIdentity struct {
	ip   netip.Addr
	user string
}

type correlationFailure struct {
	identity               loginIdentity
	first, qualified, last time.Time
}

type failureTimes map[loginIdentity][]time.Time

func (f failureTimes) add(id loginIdentity, at time.Time) {
	if !at.IsZero() && (id.ip.IsValid() || id.user != "") {
		f[id] = append(f[id], at)
	}
}

func (f failureTimes) bursts() []correlationFailure {
	out := []correlationFailure{}
	for id, times := range f {
		sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
		for start, at := range times {
			end := start + minBruteFailures - 1
			if end >= len(times) {
				break
			}
			if times[end].Sub(at) > correlationWindow {
				continue
			}
			if len(out) > 0 {
				prev := &out[len(out)-1]
				if prev.identity == id && !at.After(prev.last) && times[end].Sub(prev.first) <= correlationWindow {
					prev.last = times[end]
					continue
				}
			}
			out = append(out, correlationFailure{id, at, times[end], times[end]})
		}
	}
	return out
}

var (
	sshIdentity      = regexp.MustCompile(`(?i)(?:Failed \S+|Accepted \S+) for (?:invalid user )?(\S+) from (\S+)|Invalid user (\S+) from (\S+)`)
	correlationField = regexp.MustCompile(`(?:^|[\s,])(?i:addr|rhost|ip|acct|ruser|user|actor|name)=("[^"]*"|[^\s,]+)`)
)

func correlationIP(raw string) netip.Addr {
	ip, err := netip.ParseAddr(strings.Trim(raw, `[](),"'`))
	if err != nil {
		return netip.Addr{}
	}
	return ip.Unmap().WithZone("")
}

func eventLoginIdentity(detail string) loginIdentity {
	var id loginIdentity
	if m := sshIdentity.FindStringSubmatch(detail); m != nil {
		if m[1] != "" {
			return loginIdentity{correlationIP(m[2]), m[1]}
		}
		return loginIdentity{correlationIP(m[4]), m[3]}
	}
	detail = strings.TrimSpace(detail)
	if user, rest, ok := strings.Cut(detail, " @ "); ok {
		fields := strings.Fields(rest)
		if len(fields) > 0 {
			id.ip = correlationIP(fields[0])
		}
		id.user = user
		return id
	}
	for _, match := range correlationField.FindAllStringSubmatch(detail, -1) {
		key, _, _ := strings.Cut(strings.TrimLeft(match[0], " ,\t"), "=")
		value := strings.Trim(match[1], `"'`)
		switch strings.ToLower(key) {
		case "addr", "rhost", "ip":
			if ip := correlationIP(value); ip.IsValid() {
				id.ip = ip
			}
		case "actor", "acct", "ruser", "user", "name":
			if value != "" && value != "?" && (id.user == "" || key == "actor") {
				id.user = value
			}
		}
	}
	fields := strings.Fields(detail)
	if !id.ip.IsValid() && len(fields) > 0 {
		id.ip = correlationIP(fields[0])
		if id.ip.IsValid() && id.user == "" && len(fields) > 1 && fields[1] != "失败" && fields[1] != "成功登录" {
			id.user = fields[1]
		}
	}
	return id
}

func correlationTime(event EventLogItem) time.Time {
	for _, value := range []string{strings.TrimSpace(event.Time), strings.TrimSpace(event.Detail)} {
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02T15:04:05", "2006-01-02 15:04"} {
			candidate := value
			if layout == time.RFC3339Nano {
				candidate, _, _ = strings.Cut(candidate, " ")
			} else if len(candidate) > len(layout) {
				candidate = candidate[:len(layout)]
			}
			if at, err := time.ParseInLocation(layout, candidate, time.Local); err == nil {
				return at
			}
		}
	}
	return time.Time{}
}

func (b correlationFailure) matches(id loginIdentity, at time.Time, accountCreation bool) bool {
	if at.IsZero() || at.Before(b.qualified) || at.Sub(b.last) > correlationWindow {
		return false
	}
	if accountCreation {
		return !b.identity.ip.IsValid() || !id.ip.IsValid() || b.identity.ip == id.ip
	}
	if b.identity.ip.IsValid() && id.ip.IsValid() {
		return b.identity.ip == id.ip && (b.identity.user == "" || id.user == "" || b.identity.user == id.user)
	}
	if b.identity.user != "" && id.user != "" {
		return b.identity.user == id.user
	}
	return false
}

// CollectCorrelations 内置检测规则引擎（Sigma 式多条件关联）：跨「日志/登录会话/持久化/进程」维度
// 关联已采集痕迹，产出高置信度的攻击研判结论（区别于单点告警，直接给出"是否被入侵"的判断）。
func CollectCorrelations(r *ScanResult) []EventLogItem {
	if r == nil {
		return nil
	}
	var out []EventLogItem
	var brute []correlationFailure
	for _, e := range r.EventLogs {
		if e.loginFailures != nil {
			brute = append(brute, e.loginFailures...)
			continue
		}
		if e.Channel == "btmp" || ((e.Channel == "auth.log" || e.Channel == "journald") && strings.Contains(e.Category, "爆破")) {
			id, at := eventLoginIdentity(e.Detail), correlationTime(e)
			if !at.IsZero() && (id.ip.IsValid() || id.user != "") {
				brute = append(brute, correlationFailure{id, at, at, at})
			}
		}
	}

	add := func(score int, cat, detail, reason string) {
		var rr riskAccumulator
		rr.add(score, reason)
		it := EventLogItem{Channel: "correlation", Category: cat, Detail: detail}
		it.RiskLevel, it.RiskScore, it.RiskReasons = rr.result()
		out = append(out, it)
	}

	var success, created []string
	type chainLogin struct {
		at    time.Time
		burst correlationFailure
	}
	type creationEvent struct {
		at     time.Time
		ip     netip.Addr
		detail string
	}
	var chainLogins []chainLogin
	var creations []creationEvent
	for _, e := range r.EventLogs {
		newUser := e.Category == "新建用户" && (e.Channel == "auth.log" || e.Channel == "journald" || e.Channel == "auditd")
		login := (e.Channel == "wtmp" && e.Category == "登录成功会话") ||
			((e.Channel == "auth.log" || e.Channel == "journald") && e.Category == "SSH 登录成功")
		if !newUser && !login {
			continue
		}
		id, at := eventLoginIdentity(e.Detail), correlationTime(e)
		var matched bool
		var chainBurst correlationFailure
		for _, attempt := range brute {
			if !attempt.matches(id, at, newUser) {
				continue
			}
			matched = true
			if newUser || !id.ip.IsValid() || id.user == "" {
				break
			}
			if id == attempt.identity && attempt.last.After(chainBurst.last) {
				chainBurst = attempt
			}
		}
		if !matched {
			continue
		}
		sample := at.Format(time.RFC3339) + " " + e.Detail
		if login {
			if len(success) < 3 {
				success = append(success, sample)
			}
			if !chainBurst.last.IsZero() {
				chainLogins = append(chainLogins, chainLogin{at, chainBurst})
			}
		}
		if newUser {
			if len(created) < 3 {
				created = append(created, sample)
			}
			creations = append(creations, creationEvent{at, id.ip, sample})
		}
	}
	if len(success) > 0 {
		add(80, "研判:疑似爆破成功入侵",
			"成功登录样本: "+strings.Join(success, "; "),
			"爆破与成功登录的来源 IP 或账号吻合，且在 24 小时内——核实是否为本人登录")
	}
	if len(created) > 0 {
		add(75, "研判:疑似后门账号", "新建用户样本: "+strings.Join(created, "; "),
			"爆破后 24 小时内出现新建用户，且可比较的来源 IP 一致——核实账号创建者和用途")
	}
chain:
	for _, login := range chainLogins {
		for _, creation := range creations {
			sameWholeSecond := login.at.Nanosecond() == 0 && creation.at.Equal(login.at)
			if (!sameWholeSecond && !creation.at.After(login.at)) || creation.at.Sub(login.at) > correlationWindow ||
				creation.at.Sub(login.burst.last) > correlationWindow ||
				(creation.ip.IsValid() && creation.ip != login.burst.identity.ip) {
				continue
			}
			add(90, "研判:爆破成功并新建后门账号",
				fmt.Sprintf("爆破来源 %s，目标账号 %q，爆破成立于 %s，登录成功于 %s；新建用户: %s",
					login.burst.identity.ip, login.burst.identity.user, login.burst.qualified.Format(time.RFC3339),
					login.at.Format(time.RFC3339), creation.detail),
				"同来源 IP 和账号的爆破与登录成功之后，在时间窗内出现新建用户——核实创建者和用途")
			break chain
		}
	}
	for _, p := range r.Persistence {
		if p.Category == "反弹shell" {
			add(85, "研判:活动反弹shell", p.Name+" "+p.Command,
				"检出活动反弹 shell 进程，主机大概率已被控——建议立即隔离取证")
		}
		if p.Category == "无文件进程(deleted)" {
			add(60, "研判:无文件驻留进程", p.Name+" "+p.Command,
				"存在可执行已删除仍在运行的进程，典型无文件后门，建议 dump 内存留证")
		}
	}
	return out
}
