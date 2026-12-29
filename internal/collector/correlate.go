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
	if corrWindows(r) {
		collectWindowsCorrelations(r, add)
	}
	return out
}

func corrWindows(r *ScanResult) bool {
	if r.Host.OS != "" {
		return strings.EqualFold(r.Host.OS, "windows")
	}
	if strings.Contains(strings.ToLower(r.Host.Platform), "windows") {
		return true
	}
	for _, e := range r.EventLogs {
		if corrWindowsChannel(e.Channel) {
			return true
		}
	}
	for _, n := range r.NetRecon {
		if n.Kind == "SMB" {
			return true
		}
	}
	return len(r.ExecArtifacts) > 0
}

func corrWindowsChannel(channel string) bool {
	return strings.EqualFold(channel, "Security") || strings.EqualFold(channel, "System") ||
		strings.HasPrefix(strings.ToLower(channel), "microsoft-windows-")
}

func corrEventHas(category string, values ...string) bool {
	for _, value := range values {
		if strings.Contains(category, value) {
			return true
		}
	}
	return false
}

func winLogonIdentity(detail string) (account string, ip netip.Addr) {
	for _, field := range strings.SplitN(detail, "；", 3) {
		if value, ok := strings.CutPrefix(field, "登录账号="); ok {
			account = strings.ToLower(strings.TrimSpace(value))
		}
		if value, ok := strings.CutPrefix(field, "来源IP="); ok {
			ip, _ = netip.ParseAddr(strings.TrimSpace(value))
			ip = ip.Unmap()
			if ip.IsUnspecified() || ip.IsLoopback() {
				ip = netip.Addr{}
			}
		}
	}
	return account, ip
}

const winLogonTimeLayout = "2006-01-02 15:04:05"

func winLogonTime(stamp string) time.Time {
	t, _ := time.Parse(winLogonTimeLayout, stamp)
	return t
}

func corrEventDelay(a, b EventLogItem, window time.Duration) (possible, known bool) {
	start, end := winLogonTime(a.Time), winLogonTime(b.Time)
	if start.IsZero() || end.IsZero() {
		return true, false
	}
	delta := end.Sub(start)
	return delta >= 0 && delta <= window, true
}

func corrWindowsBruteForce(e EventLogItem) bool {
	return e.EventID == 4625 && e.RiskScore >= 40 ||
		e.EventID != 4625 && corrEventHas(e.Category, "爆破") && e.RiskScore >= psRiskMediumMin
}

func corrLogonPair(failures, successes []EventLogItem) (EventLogItem, EventLogItem, int) {
	var first, second EventLogItem
	best := 0
	for _, success := range successes {
		suser, sip := winLogonIdentity(success.Detail)
		at := winLogonTime(success.Time)
		for _, failure := range failures {
			if len(failure.winFailures) > 0 && !at.IsZero() {
				end := sort.Search(len(failure.winFailures), func(i int) bool {
					return failure.winFailures[i].After(at)
				})
				if end < minBruteFailures || at.Sub(failure.winFailures[end-minBruteFailures]) > 30*time.Minute {
					continue
				}
				failure.Time = failure.winFailures[end-1].Format(winLogonTimeLayout)
			}
			possible, timed := corrEventDelay(failure, success, 30*time.Minute)
			if !possible {
				continue
			}
			fuser, fip := winLogonIdentity(failure.Detail)
			bothIPs, bothUsers := fip.IsValid() && sip.IsValid(), fuser != "" && suser != ""
			if bothIPs && fip != sip || bothUsers && fuser != suser {
				continue
			}
			score := 35
			if timed && (bothIPs || bothUsers) && (failure.RiskScore == 0 || failure.RiskScore >= psRiskMediumMin) {
				score = 80
			}
			if score > best {
				first, second, best = failure, success, score
			}
		}
	}
	return first, second, best
}

func relatedWindowsLogons(events, candidates []EventLogItem) []EventLogItem {
	type logonKey struct{ category, account, ip string }
	key := func(e EventLogItem) logonKey {
		account, ip := winLogonIdentity(e.Detail)
		return logonKey{e.Category, account, ip.String()}
	}
	var failures []EventLogItem
	reported := map[logonKey]string{}
	for _, e := range events {
		if corrWindowsBruteForce(e) {
			failures = append(failures, e)
		}
		if e.EventID == 4624 {
			reported[key(e)] = e.Time
		}
	}
	var related []EventLogItem
	seen := map[logonKey]bool{}
	for _, e := range candidates {
		k := key(e)
		if seen[k] {
			continue
		}
		if _, _, score := corrLogonPair(failures, []EventLogItem{e}); score < psRiskHighMin {
			continue
		}
		seen[k] = true
		if stamp, ok := reported[k]; ok && stamp == e.Time {
			continue
		}
		related = append(related, e)
		if len(related) == 20 {
			break
		}
	}
	return related
}

func corrSample(s string) string {
	if runes := []rune(s); len(runes) > 180 {
		return string(runes[:180]) + "…"
	}
	return s
}

func corrEventSample(e EventLogItem) string {
	return fmt.Sprintf("%d %s %s", e.EventID, e.Time, corrSample(e.Detail))
}

func collectWindowsCorrelations(r *ScanResult, add func(int, string, string, string)) {
	var failures, successes, accountChanges, clearLogs []EventLogItem
	for _, e := range r.EventLogs {
		if e.Channel == "correlation" || e.Channel != "" && !corrWindowsChannel(e.Channel) {
			continue
		}
		switch {
		case corrWindowsBruteForce(e):
			failures = append(failures, e)
		case e.EventID == 4624 || corrEventHas(e.Category, "登录成功"):
			successes = append(successes, e)
		case e.EventID == 4720 || e.EventID == 4732 || e.EventID == 4728 || corrEventHas(e.Category, "新建用户", "创建用户", "特权组"):
			accountChanges = append(accountChanges, e)
		case !strings.HasPrefix(e.Category, "应用日志") && (e.EventID == 1102 || e.EventID == 104 ||
			corrEventHas(e.Category, "清除日志", "日志被清")):
			clearLogs = append(clearLogs, e)
		}
	}
	if first, second, score := corrLogonPair(failures, successes); score > 0 {
		reason := "登录失败后出现成功登录，但缺少足够的共同来源、账户或时间信息；需核实是否同一登录链"
		if score >= psRiskHighMin {
			reason = "同一来源或账户在 30 分钟内由登录失败转为成功；核实是否为授权登录"
		}
		add(score, "Windows 疑似爆破成功入侵", corrEventSample(first)+" → "+corrEventSample(second), reason)
	}
accountLoop:
	for _, change := range accountChanges {
		if change.EventID == 4732 && !corrEventHas(change.Category, "特权组") &&
			change.RiskScore < psRiskHighMin && change.RiskLevel != RiskHigh {
			continue
		}
		for _, failure := range failures {
			if possible, timed := corrEventDelay(failure, change, 2*time.Hour); possible {
				score := 45
				if timed {
					score = 70
				}
				add(score, "Windows 疑似爆破后建立后门账号", corrEventSample(failure)+" → "+corrEventSample(change),
					"登录失败与帐户创建或特权组变更同现；请核实时间及操作者")
				break accountLoop
			}
		}
	}

	var suspicious []string
	for _, p := range r.Persistence {
		if riskRank(p.RiskLevel) >= riskRank(RiskMedium) && p.Category != winPipeCategory && p.Category != winDLLCategory {
			suspicious = append(suspicious, p.Category+" "+p.Name+" "+p.Command+" "+p.Location)
		}
	}
	for _, p := range r.Processes {
		if riskRank(p.RiskLevel) >= riskRank(RiskMedium) {
			suspicious = append(suspicious, p.Name+" "+p.Exe)
		}
	}
	if len(clearLogs) > 0 {
		var context string
		switch {
		case len(suspicious) > 0:
			context = corrSample(suspicious[0])
		case len(accountChanges) > 0:
			context = corrEventSample(accountChanges[0])
		default:
			for _, a := range r.Accounts {
				if riskRank(a.RiskLevel) >= riskRank(RiskMedium) {
					context = "可疑账户 " + a.Username
					break
				}
			}
		}
		if context != "" {
			add(80, "Windows 清日志掩盖入侵痕迹", corrEventSample(clearLogs[0])+"；"+context,
				"安全或系统日志被清除，同时检出可疑持久化、进程或账户活动；核实维护变更")
		}
	}
	corrWindowsMemoryNetwork(r, add)
	corrWindowsExecution(r.ExecArtifacts, suspicious, add)
}

func corrWindowsMemoryNetwork(r *ScanResult, add func(int, string, string, string)) {
	memory := map[int32]string{}
	var memorySample, unattributed string
	note := func(pid int32, text string) {
		if pid > 0 {
			memory[pid] = text
		} else if unattributed == "" {
			unattributed = text
		}
		if memorySample == "" {
			memorySample = text
		}
	}
	for _, p := range r.Processes {
		reasons := strings.Join(p.RiskReasons, " ")
		if riskRank(p.RiskLevel) >= riskRank(RiskMedium) &&
			!strings.Contains(reasons, memAnomalyDowngraded) && corrEventHas(reasons, winStompSignal, "反射注入", "反射加载", "reflective PE") {
			note(p.PID, p.Name+" "+corrSample(reasons))
		}
	}
	for _, p := range r.Persistence {
		if riskRank(p.RiskLevel) < riskRank(RiskMedium) {
			continue
		}
		switch p.Category {
		case winPipeCategory:
			if p.RiskLevel == RiskHigh {
				note(0, p.Category+" "+p.Name)
			}
		case winDLLCategory:
			var pid int32
			if _, tail, ok := strings.Cut(p.Command, "(PID "); ok {
				_, _ = fmt.Sscanf(tail, "%d", &pid)
			}
			note(pid, p.Category+" "+p.Name+" "+p.Command)
		}
	}
	if memorySample == "" {
		return
	}
	const category = "Windows 内存注入/C2通道与网络活动关联"
	var network string
	for _, c := range r.Connections {
		if !isPublicIP(c.RemoteAddr) || riskRank(c.RiskLevel) < riskRank(RiskMedium) {
			continue
		}
		endpoint := fmt.Sprintf("%s → %s:%d", c.ProcessName, c.RemoteAddr, c.RemotePort)
		if related := memory[c.PID]; related != "" {
			add(85, category, corrSample(related)+"；"+endpoint, "同一进程出现内存或 DLL 异常与可疑外连")
			return
		}
		if network == "" && (c.PID <= 0 || unattributed != "") {
			network = endpoint
		}
	}
	if network != "" && unattributed != "" {
		memorySample = unattributed
	}
	if network == "" {
		for _, item := range r.NetRecon {
			if item.Kind == "SMB" && riskRank(item.RiskLevel) >= riskRank(RiskMedium) {
				network = "SMB " + item.Value + " " + corrSample(item.Detail)
				break
			}
		}
	}
	if network != "" {
		add(50, category, corrSample(memorySample)+"；"+network, "内存/C2 通道异常与可疑网络活动在同一主机出现；未证实同一进程")
	}
}

func corrWindowsExecution(artifacts []ExecArtifactItem, suspicious []string, add func(int, string, string, string)) {
	const category = "Windows 落地执行与持久化/反取证关联"
	var candidate, context string
	for _, a := range artifacts {
		switch a.Source {
		case "ShimCache", "SRUM", "Prefetch", "RecentLNK", "Recent", "LNK", "JumpList", "Zone.Identifier", "$MFT", "USN日志":
		default:
			continue
		}
		if a.RiskLevel == "" || a.RiskLevel == RiskInfo || a.Name == "" || len(suspicious) == 0 {
			continue
		}
		detail := a.Source + " " + a.Name + " " + corrSample(a.Detail)
		if candidate == "" {
			candidate, context = detail, suspicious[0]
		}
		path := winEvidencePath(a.Name)
		if !corrWindowsDrivePath(path) {
			path, _, _ = strings.Cut(winEvidencePath(a.Detail), "；")
		}
		if !corrWindowsDrivePath(path) {
			continue
		}
		for _, s := range suspicious {
			if corrWindowsPathIn(winEvidencePath(s), path) {
				add(75, category, detail+"；"+corrSample(s), "可疑取证工件与持久化或进程使用相同绝对路径；需核实时间")
				return
			}
		}
	}
	if candidate != "" {
		add(45, category, candidate+"；"+corrSample(context), "可疑执行或反取证工件与持久化/进程异常同现，未确认属于同一文件")
	}
}

func corrWindowsDrivePath(path string) bool {
	return len(path) > 3 && path[0] >= 'a' && path[0] <= 'z' && path[1:3] == `:\`
}

func corrWindowsPathIn(context, path string) bool {
	const delimiters = " \"';=\t"
	for start := 0; path != "" && start < len(context); {
		offset := strings.Index(context[start:], path)
		if offset < 0 {
			break
		}
		i := start + offset
		end := i + len(path)
		if (i == 0 || strings.IndexByte(delimiters, context[i-1]) >= 0) &&
			(end == len(context) || strings.IndexByte(delimiters, context[end]) >= 0) {
			return true
		}
		start = i + 1
	}
	return false
}

func corrFirstField(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return ""
}

func corrFirstN(ss []string, n int) []string {
	if len(ss) > n {
		return ss[:n]
	}
	return ss
}
