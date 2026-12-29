package collector

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	correlationWindow = 24 * time.Hour
	creationLogWindow = 5 * time.Second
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
	creationField    = regexp.MustCompile(`(?i)(?:^|[\s,])(?:['])?(addr|rhost|ip|actor|creator|by|auid)=("[^"]*"|'[^']*'|[^\s,]+)`)
	auditCreatedUser = regexp.MustCompile(`(?:^|\s)acct=("[^"]*"|[^\s,]+)`)
	textCreatedUser  = regexp.MustCompile(`(?i)\bnew user:\s*name=("[^"]*"|[^\s,]+)`)
	sudoInvoker      = regexp.MustCompile(`(?:^|\s)sudo(?:\[\d+\])?:\s+(\S+)\s*:`)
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

func (b correlationFailure) inWindow(at time.Time) bool {
	return !at.IsZero() && !at.Before(b.qualified) && at.Sub(b.last) <= correlationWindow
}

func (b correlationFailure) matches(id loginIdentity, at time.Time) bool {
	if !b.inWindow(at) {
		return false
	}
	if b.identity.ip.IsValid() && id.ip.IsValid() {
		return b.identity.ip == id.ip && (b.identity.user == "" || id.user == "" || b.identity.user == id.user)
	}
	if b.identity.user != "" && id.user != "" {
		return b.identity.user == id.user
	}
	return false
}

type creationIdentity struct {
	ip    netip.Addr
	actor string
	auid  string
}

func accountCreator(detail string) creationIdentity {
	var id creationIdentity
	for _, field := range creationField.FindAllStringSubmatch(detail, -1) {
		value := strings.Trim(field[2], `"'`)
		if value == "" || value == "?" || value == "unset" || value == "(null)" {
			continue
		}
		switch strings.ToLower(field[1]) {
		case "addr", "rhost", "ip":
			if ip := correlationIP(value); ip.IsValid() {
				id.ip = ip
			}
		case "auid":
			if uid, err := strconv.ParseUint(value, 10, 32); err == nil && uid != 1<<32-1 {
				id.auid = strconv.FormatUint(uid, 10)
			}
		default:
			id.actor = value
		}
	}
	if id.actor == "" {
		if m := sudoInvoker.FindStringSubmatch(detail); m != nil {
			id.actor = m[1]
		}
	}
	return id
}

type creationAttribution struct {
	ip, actor string
}

func (a creationAttribution) strength() int {
	switch {
	case a.ip != "" && a.actor != "":
		return 2
	case a.ip != "" || a.actor != "":
		return 1
	default:
		return 0
	}
}

func (a creationAttribution) String() string {
	switch a.strength() {
	case 2:
		return fmt.Sprintf("来源 IP %s 与操作账号 %q 均匹配", a.ip, a.actor)
	case 1:
		if a.ip != "" {
			return fmt.Sprintf("仅来源 IP %s 匹配；操作账号未确认", a.ip)
		}
		return fmt.Sprintf("仅操作账号 %q 匹配；来源 IP 未确认", a.actor)
	default:
		return "仅时间窗关联；来源 IP 和操作账号均未确认"
	}
}

func (c creationIdentity) compare(id loginIdentity, accountUIDs map[string]string) (creationAttribution, bool) {
	var a creationAttribution
	if c.ip.IsValid() && id.ip.IsValid() {
		if c.ip != id.ip {
			return a, false
		}
		a.ip = c.ip.String()
	}
	if c.actor != "" && id.user != "" {
		if c.actor != id.user {
			return a, false
		}
		a.actor = c.actor
	}
	if uid := accountUIDs[id.user]; c.auid != "" && uid != "" {
		if c.auid != uid {
			return a, false
		}
		a.actor = id.user
	}
	return a, true
}

type creationEvent struct {
	at     time.Time
	id     creationIdentity
	detail string
}

func (e creationEvent) sample() string {
	return e.at.Format(time.RFC3339Nano) + " " + e.detail
}

func correlatedCreations(events []EventLogItem) []creationEvent {
	type record struct {
		creationEvent
		channel, account string
		duplicate        bool
		preciseAt        time.Time
	}
	var records []record
	auditByAccount := map[string][]int{}
	for _, e := range events {
		if e.Category != "新建用户" {
			continue
		}
		var name *regexp.Regexp
		switch e.Channel {
		case "auditd":
			name = auditCreatedUser
		case "auth.log", "journald", "syslog":
			name = textCreatedUser
		default:
			continue
		}
		at := correlationTime(e)
		if at.IsZero() {
			continue
		}
		var account string
		if m := name.FindStringSubmatch(e.Detail); m != nil {
			account = strings.Trim(m[1], `"'`)
		}
		if e.Channel == "auditd" && account != "" && account != "?" {
			auditByAccount[account] = append(auditByAccount[account], len(records))
		}
		records = append(records, record{
			creationEvent: creationEvent{at, accountCreator(e.Detail), e.Detail},
			channel:       e.Channel,
			account:       account,
		})
	}
	for i := range records {
		r := &records[i]
		if r.channel == "auditd" {
			continue
		}
		best, distance := -1, creationLogWindow+1
		for _, j := range auditByAccount[r.account] {
			delta := r.at.Sub(records[j].at).Abs()
			if delta < distance {
				best, distance = j, delta
			}
		}
		if best < 0 {
			continue
		}
		r.duplicate = true
		audit := &records[best]
		before := audit.id
		if !audit.id.ip.IsValid() {
			audit.id.ip = r.id.ip
		}
		if audit.id.actor == "" && audit.id.auid == "" {
			audit.id.actor, audit.id.auid = r.id.actor, r.id.auid
		}
		useTimestamp := audit.at.Nanosecond() == 0 && r.at.Nanosecond() != 0 &&
			(audit.preciseAt.IsZero() || distance < audit.preciseAt.Sub(audit.at).Abs())
		if useTimestamp {
			audit.preciseAt = r.at
		}
		if audit.id != before || useTimestamp {
			audit.detail += fmt.Sprintf(" [%s: %s]", r.channel, r.sample())
		}
	}
	var out []creationEvent
	for _, r := range records {
		if !r.duplicate {
			if !r.preciseAt.IsZero() {
				r.at = r.preciseAt
			}
			out = append(out, r.creationEvent)
		}
	}
	return out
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
	accountUIDs := make(map[string]string, len(r.Accounts))
	for _, account := range r.Accounts {
		if account.Username != "" && account.UID >= 0 {
			accountUIDs[account.Username] = strconv.Itoa(account.UID)
		}
	}
	type chainLogin struct {
		at    time.Time
		burst correlationFailure
	}
	var chainLogins []chainLogin
	var creations []creationEvent
	for _, creation := range correlatedCreations(r.EventLogs) {
		best := -1
		var attribution creationAttribution
		for _, attempt := range brute {
			if !attempt.inWindow(creation.at) {
				continue
			}
			if a, ok := creation.id.compare(attempt.identity, accountUIDs); ok && a.strength() > best {
				attribution, best = a, a.strength()
			}
			if best == 2 {
				break
			}
		}
		if best >= 0 && len(created) < 3 {
			created = append(created, "["+attribution.String()+"] "+creation.sample())
		}
		if best >= 0 {
			creations = append(creations, creation)
		}
	}
	for _, e := range r.EventLogs {
		login := (e.Channel == "wtmp" && e.Category == "登录成功会话") ||
			((e.Channel == "auth.log" || e.Channel == "journald") && e.Category == "SSH 登录成功")
		if !login {
			continue
		}
		at := correlationTime(e)
		sample := at.Format(time.RFC3339) + " " + e.Detail
		id := eventLoginIdentity(e.Detail)
		var matched bool
		var chainBurst correlationFailure
		for _, attempt := range brute {
			if !attempt.matches(id, at) {
				continue
			}
			matched = true
			if !id.ip.IsValid() || id.user == "" {
				break
			}
			if id == attempt.identity && attempt.last.After(chainBurst.last) {
				chainBurst = attempt
			}
		}
		if !matched {
			continue
		}
		if len(success) < 3 {
			success = append(success, sample)
		}
		if !chainBurst.last.IsZero() {
			chainLogins = append(chainLogins, chainLogin{at, chainBurst})
		}
	}
	if len(success) > 0 {
		add(80, "研判:疑似爆破成功入侵",
			"成功登录样本: "+strings.Join(success, "; "),
			"爆破与成功登录的来源 IP 或账号吻合，且在 24 小时内——核实是否为本人登录")
	}
	if len(created) > 0 {
		add(75, "研判:疑似后门账号", "新建用户样本: "+strings.Join(created, "; "),
			"爆破后 24 小时内出现新建用户；样本分别标注来源 IP 和操作账号的匹配情况")
	}
	best := -1
	var chainDetail string
chain:
	for _, login := range chainLogins {
		for _, creation := range creations {
			sameWholeSecond := login.at.Nanosecond() == 0 && creation.at.Equal(login.at)
			if (!sameWholeSecond && !creation.at.After(login.at)) || creation.at.Sub(login.at) > correlationWindow ||
				creation.at.Sub(login.burst.last) > correlationWindow {
				continue
			}
			a, ok := creation.id.compare(login.burst.identity, accountUIDs)
			if !ok || a.strength() <= best {
				continue
			}
			best = a.strength()
			chainDetail = fmt.Sprintf("爆破来源 %s，目标账号 %q，爆破成立于 %s，登录成功于 %s；新建用户 [%s]: %s",
				login.burst.identity.ip, login.burst.identity.user, login.burst.qualified.Format(time.RFC3339Nano),
				login.at.Format(time.RFC3339Nano), a.String(), creation.sample())
			if best == 2 {
				break chain
			}
		}
	}
	if best == 2 {
		add(90, "研判:爆破成功并新建后门账号", chainDetail, "新建用户日志的来源 IP 和操作账号均匹配爆破后的登录")
	} else if best >= 0 {
		add(75, "研判:爆破成功后新建用户(来源未确认)", chainDetail, "尚未确认新建用户的来源 IP 和操作账号均匹配成功登录")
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
