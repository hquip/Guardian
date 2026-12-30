package scan

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"guardian/collector/host"
	"guardian/collector/memshell"
	"guardian/collector/perimeter"
	"guardian/collector/shared"
	"guardian/model"
)

const (
	creationLogWindow = 5 * time.Second
)

var (
	creationField    = regexp.MustCompile(`(?i)(?:^|[\s,])(?:['])?(addr|rhost|ip|actor|creator|by|auid)=("[^"]*"|'[^']*'|[^\s,]+)`)
	auditCreatedUser = regexp.MustCompile(`(?:^|\s)acct=("[^"]*"|[^\s,]+)`)
	textCreatedUser  = regexp.MustCompile(`(?i)\bnew user:\s*name=("[^"]*"|[^\s,]+)`)
	sudoInvoker      = regexp.MustCompile(`(?:^|\s)sudo(?:\[\d+\])?:\s+(\S+)\s*:`)
)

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
			if ip := shared.CorrelationIP(value); ip.IsValid() {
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

func (c creationIdentity) compare(id model.LoginIdentity, accountUIDs map[string]string) (creationAttribution, bool) {
	var a creationAttribution
	if c.ip.IsValid() && id.IP.IsValid() {
		if c.ip != id.IP {
			return a, false
		}
		a.ip = c.ip.String()
	}
	if c.actor != "" && id.User != "" {
		if c.actor != id.User {
			return a, false
		}
		a.actor = c.actor
	}
	if uid := accountUIDs[id.User]; c.auid != "" && uid != "" {
		if c.auid != uid {
			return a, false
		}
		a.actor = id.User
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

func correlatedCreations(events []model.EventLogItem) []creationEvent {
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
		at := shared.CorrelationTime(e)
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
func CollectCorrelations(r *model.ScanResult) []model.EventLogItem {
	if r == nil {
		return nil
	}
	var out []model.EventLogItem
	var brute []model.LoginFailure
	for _, e := range r.EventLogs {
		if e.LoginFailures != nil {
			brute = append(brute, e.LoginFailures...)
			continue
		}
		if e.Channel == "btmp" || ((e.Channel == "auth.log" || e.Channel == "journald") && strings.Contains(e.Category, "爆破")) {
			id, at := shared.EventLoginIdentity(e.Detail), shared.CorrelationTime(e)
			if !at.IsZero() && (id.IP.IsValid() || id.User != "") {
				brute = append(brute, model.LoginFailure{Identity: id, First: at, Qualified: at, Last: at})
			}
		}
	}

	Add := func(score int, cat, detail, reason string) {
		var rr shared.RiskAccumulator
		rr.Add(score, reason)
		it := model.EventLogItem{Channel: "correlation", Category: cat, Detail: detail}
		it.RiskLevel, it.RiskScore, it.RiskReasons = rr.Result()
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
		burst model.LoginFailure
	}
	var chainLogins []chainLogin
	var creations []creationEvent
	for _, creation := range correlatedCreations(r.EventLogs) {
		best := -1
		var attribution creationAttribution
		for _, attempt := range brute {
			if !shared.FailureInWindow(attempt, creation.at) {
				continue
			}
			if a, ok := creation.id.compare(attempt.Identity, accountUIDs); ok && a.strength() > best {
				attribution, best = a, a.strength()
			}
			if best == 2 {
				break
			}
		}
		if best >= 1 {
			if len(created) < 3 {
				created = append(created, "["+attribution.String()+"] "+creation.sample())
			}
			creations = append(creations, creation)
		}
	}
	for _, e := range r.EventLogs {
		login := (e.Channel == "wtmp" && e.Category == "登录成功会话") ||
			((e.Channel == "auth.log" || e.Channel == "journald") && e.Category == "SSH 登录成功")
		if !login {
			continue
		}
		at := shared.CorrelationTime(e)
		sample := at.Format(time.RFC3339) + " " + e.Detail
		id := shared.EventLoginIdentity(e.Detail)
		var matched bool
		var chainBurst model.LoginFailure
		for _, attempt := range brute {
			if !shared.FailureMatches(attempt, id, at) {
				continue
			}
			matched = true
			if !id.IP.IsValid() || id.User == "" {
				break
			}
			if id == attempt.Identity && attempt.Last.After(chainBurst.Last) {
				chainBurst = attempt
			}
		}
		if !matched {
			continue
		}
		if len(success) < 3 {
			success = append(success, sample)
		}
		if !chainBurst.Last.IsZero() {
			chainLogins = append(chainLogins, chainLogin{at, chainBurst})
		}
	}
	if len(success) > 0 {
		Add(80, "研判:疑似爆破成功入侵",
			"成功登录样本: "+strings.Join(success, "; "),
			"爆破与成功登录的来源 IP 吻合，双方均记录账号时账号也须匹配，且在 24 小时内——核实是否为本人登录")
	}
	if len(created) > 0 {
		Add(75, "研判:疑似后门账号", "新建用户样本: "+strings.Join(created, "; "),
			"爆破后 24 小时内出现新建用户；样本分别标注来源 IP 和操作账号的匹配情况")
	}
	best := -1
	var chainDetail string
chain:
	for _, login := range chainLogins {
		for _, creation := range creations {
			sameWholeSecond := login.at.Nanosecond() == 0 && creation.at.Equal(login.at)
			if (!sameWholeSecond && !creation.at.After(login.at)) || creation.at.Sub(login.at) > shared.CorrelationWindow ||
				creation.at.Sub(login.burst.Last) > shared.CorrelationWindow {
				continue
			}
			a, ok := creation.id.compare(login.burst.Identity, accountUIDs)
			if !ok || a.strength() < 1 || a.strength() <= best {
				continue
			}
			best = a.strength()
			chainDetail = fmt.Sprintf("爆破来源 %s，目标账号 %q，爆破成立于 %s，登录成功于 %s；新建用户 [%s]: %s",
				login.burst.Identity.IP, login.burst.Identity.User, login.burst.Qualified.Format(time.RFC3339Nano),
				login.at.Format(time.RFC3339Nano), a.String(), creation.sample())
			if best == 2 {
				break chain
			}
		}
	}
	if best == 2 {
		Add(90, "研判:爆破成功并新建后门账号", chainDetail, "新建用户日志的来源 IP 和操作账号均匹配爆破后的登录")
	} else if best == 1 {
		Add(75, "研判:爆破成功后新建用户(来源未确认)", chainDetail, "尚未确认新建用户的来源 IP 和操作账号均匹配成功登录")
	}
	for _, p := range r.Persistence {
		if p.Category == "反弹shell" {
			Add(85, "研判:活动反弹shell", p.Name+" "+p.Command,
				"检出活动反弹 shell 进程，主机大概率已被控——建议立即隔离取证")
		}
		if p.Category == "无文件进程(deleted)" {
			Add(60, "研判:无文件驻留进程", p.Name+" "+p.Command,
				"存在可执行已删除仍在运行的进程，典型无文件后门，建议 dump 内存留证")
		}
	}
	if corrWindows(r) {
		collectWindowsCorrelations(r, Add)
	}
	collectTrafficCorrelations(r, Add)
	return append(out, collectPerimeterCorrelations(r)...)
}

var (
	perimeterHostIP       = regexp.MustCompile("[a-zA-Z0-9_.:%-]+")
	perimeterAccount      = regexp.MustCompile("(?i)(?:^|[\\s,;；])(?:TargetUserName|SubjectUserName|actor|acct|user|name|登录账号|账号|账户)\\s*[=:：]\\s*(\"[^\"]*\"|[^\\s,;；]+)")
	perimeterGroupAccount = regexp.MustCompile("(?:^|\\s)账户 (.+?) 加入本地组 |（操作者 ([^，]+)，4732）")
)

func collectPerimeterCorrelations(r *model.ScanResult) []model.EventLogItem {
	ips := map[netip.Addr]model.EventLogItem{}
	users := map[string]map[string]model.EventLogItem{}
	for _, event := range r.EventLogs {
		src, dst, user := perimeter.EventIdentity(event)
		for _, ip := range []netip.Addr{src, dst} {
			if perimeter.IsExternal(ip) {
				ips[ip] = event
			}
		}
		domain, user := perimeterAccountIdentity(user)
		if (event.Channel == perimeter.VPN || event.Channel == perimeter.Bastion) && usablePerimeterUser(user) {
			if users[user] == nil {
				users[user] = map[string]model.EventLogItem{}
			}
			users[user][domain] = event
		}
	}
	if len(ips) == 0 && len(users) == 0 {
		return nil
	}

	var out []model.EventLogItem
	emit := func(event model.EventLogItem, category, detail, reason string) {
		out = append(out, model.EventLogItem{Time: event.Time, Channel: "correlation", Category: category,
			Detail: detail, RiskLevel: model.RiskHigh, RiskScore: 80, RiskReasons: []string{reason}})
	}
	matchIP := func(ip netip.Addr, hostSource string) {
		if event, ok := ips[ip]; ok {
			delete(ips, ip)
			emit(event, "边界入口与主机活动关联", fmt.Sprintf("IP %s 同时出现在 %s 和 %s", ip, event.Channel, hostSource),
				"边界日志与主机侧记录包含同一个外部 IP；核实两条活动是否相关")
		}
	}
	seenUsers := map[[2]string]bool{}
	matchUser := func(account, hostSource string) {
		domain, user := perimeterAccountIdentity(account)
		candidates := users[user]
		matchedDomain := domain
		event, found := candidates[domain]
		if !found {
			for candidate, item := range candidates {
				if candidate == "" || !perimeterDomainsMatch(domain, candidate) {
					continue
				}
				if found {
					return
				}
				matchedDomain, event, found = candidate, item, true
			}
		}
		if !found {
			matchedDomain = ""
			event, found = candidates[""]
		}
		if !found {
			return
		}
		key := [2]string{user, matchedDomain}
		if seenUsers[key] {
			return
		}
		seenUsers[key] = true
		emit(event, "边界账号与主机行为关联", fmt.Sprintf("账号 %q 同时出现在 %s 和 %s", user, event.Channel, hostSource),
			"边界认证或审计记录与主机登录、提权或建号记录包含同名账号；核实是否为同一主体")
	}
	for _, event := range r.EventLogs {
		switch event.Channel {
		case "correlation", "AWS CloudTrail", "Aliyun ActionTrail", "Tencent CloudAudit", "Huawei CTS":
			continue
		}
		if perimeter.IsChannel(event.Channel) {
			continue
		}
		hostSource := "主机日志 " + event.Channel
		if len(ips) > 0 {
			for _, token := range perimeterHostIP.FindAllString(event.Detail, -1) {
				ip := shared.CorrelationIP(strings.TrimSuffix(token, "."))
				if !ip.IsValid() {
					if addr, err := netip.ParseAddrPort(token); err == nil {
						ip = addr.Addr().Unmap().WithZone("")
					}
				}
				matchIP(ip, hostSource)
			}
		}
		if len(users) == 0 || !hostAccountActivity(event) {
			continue
		}
		matchUser(shared.EventLoginIdentity(event.Detail).User, hostSource)
		matchUser(accountCreator(event.Detail).actor, hostSource)
		for _, field := range perimeterAccount.FindAllStringSubmatch(event.Detail, -1) {
			matchUser(strings.Trim(field[1], "\"'"), hostSource)
		}
		if event.EventID == 4732 && corrWindowsChannel(event.Channel) {
			for _, group := range perimeterGroupAccount.FindAllStringSubmatch(event.Detail, -1) {
				for _, account := range group[1:] {
					matchUser(account, hostSource)
				}
			}
		}
	}
	for _, w := range r.WebLogs {
		matchIP(shared.CorrelationIP(w.ClientIP), "主机 Web 访问日志")
	}
	for _, conn := range r.Connections {
		matchIP(shared.CorrelationIP(conn.RemoteAddr), "主机网络连接")
	}
	return out
}

func perimeterAccountIdentity(user string) (domain, name string) {
	user = strings.TrimSpace(user)
	if len(user) >= 3 && strings.EqualFold(user[:3], "CN=") {
		name, rest, _ := strings.Cut(user[3:], ",")
		var labels []string
		for _, part := range strings.Split(rest, ",") {
			key, value, _ := strings.Cut(strings.TrimSpace(part), "=")
			if strings.EqualFold(key, "DC") && value != "" {
				labels = append(labels, value)
			}
		}
		return strings.ToLower(strings.Join(labels, ".")), strings.TrimSpace(name)
	}
	if domain, name, ok := strings.Cut(user, "\\"); ok {
		return strings.ToLower(domain), name
	}
	name, domain, _ = strings.Cut(user, "@")
	return strings.ToLower(domain), name
}

func perimeterDomainsMatch(a, b string) bool {
	if a == "" || b == "" || a == b {
		return true
	}
	aLabel, _, aQualified := strings.Cut(a, ".")
	bLabel, _, bQualified := strings.Cut(b, ".")
	return aQualified != bQualified && aLabel == bLabel
}

func usablePerimeterUser(user string) bool {
	return user != "" && user != "-" && user != "?" && user != "(null)"
}

func hostAccountActivity(event model.EventLogItem) bool {
	switch event.EventID {
	case 4624, 4625, 4672, 4720, 4732:
		return corrWindowsChannel(event.Channel)
	}
	return shared.EventCategoryContains(event.Category, "登录", "提权", "新建用户", "创建用户", "login", "logon", "sudo", "account creation")
}

func corrWindows(r *model.ScanResult) bool {
	if r.Host.OS != "" {
		return strings.EqualFold(r.Host.OS, "windows")
	}
	if strings.Contains(strings.ToLower(r.Host.Platform), "windows") {
		return true
	}
	for _, e := range r.EventLogs {
		if e.WindowsEvidence != nil || corrWindowsChannel(e.Channel) {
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

func corrSample(s string) string {
	if runes := []rune(s); len(runes) > 180 {
		return string(runes[:180]) + "…"
	}
	return s
}

func corrEventSample(e model.EventLogItem) string {
	return fmt.Sprintf("%d %s %s", e.EventID, e.Time, corrSample(e.Detail))
}

func collectWindowsCorrelations(r *model.ScanResult, Add func(int, string, string, string)) {
	var failures, successes, accountChanges, clearLogs []model.EventLogItem
	for _, e := range r.EventLogs {
		if e.SigmaRule != nil || e.Channel == "correlation" || e.Channel != "" && !corrWindowsChannel(e.Channel) {
			continue
		}
		if e.WindowsEvidence != nil && e.RiskLevel == model.RiskInfo && e.Detail == "" {
			continue
		}
		switch {
		case shared.IsWindowsBruteForce(e):
			failures = append(failures, e)
		case e.EventID == 4624 || shared.EventCategoryContains(e.Category, "登录成功"):
			successes = append(successes, e)
		case e.EventID == 4720 || e.EventID == 4732 || e.EventID == 4728 || shared.EventCategoryContains(e.Category, "新建用户", "创建用户", "特权组"):
			accountChanges = append(accountChanges, e)
		case !strings.HasPrefix(e.Category, "应用日志") && (e.EventID == 1102 || e.EventID == 104 ||
			shared.EventCategoryContains(e.Category, "清除日志", "日志被清")):
			clearLogs = append(clearLogs, e)
		}
	}
	if first, second, score := shared.WindowsLogonPair(failures, successes); score > 0 {
		reason := "登录失败后出现成功登录，但缺少足够的共同来源、账户或时间信息；需核实是否同一登录链"
		if score >= shared.RiskHighMin {
			reason = "同一来源或账户在 30 分钟内由登录失败转为成功；核实是否为授权登录"
		}
		Add(score, "Windows 疑似爆破成功入侵", corrEventSample(first)+" → "+corrEventSample(second), reason)
	}
accountLoop:
	for _, change := range accountChanges {
		if change.EventID == 4732 && !shared.EventCategoryContains(change.Category, "特权组") &&
			change.RiskScore < shared.RiskHighMin && change.RiskLevel != model.RiskHigh {
			continue
		}
		for _, failure := range failures {
			if possible, timed := shared.WinEventDelay(failure, change, 2*time.Hour); possible {
				score := 45
				if timed {
					score = 70
				}
				Add(score, "Windows 疑似爆破后建立后门账号", corrEventSample(failure)+" → "+corrEventSample(change),
					"登录失败与帐户创建或特权组变更同现；请核实时间及操作者")
				break accountLoop
			}
		}
	}

	var suspicious []string
	for _, p := range r.Persistence {
		if shared.RiskRank(p.RiskLevel) >= shared.RiskRank(model.RiskMedium) && p.Category != host.WinPipeCategory && p.Category != host.WinDLLCategory {
			suspicious = append(suspicious, p.Category+" "+p.Name+" "+p.Command+" "+p.Location)
		}
	}
	for _, p := range r.Processes {
		if shared.RiskRank(p.RiskLevel) >= shared.RiskRank(model.RiskMedium) {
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
				if shared.RiskRank(a.RiskLevel) >= shared.RiskRank(model.RiskMedium) {
					context = "可疑账户 " + a.Username
					break
				}
			}
		}
		if context != "" {
			Add(80, "Windows 清日志掩盖入侵痕迹", corrEventSample(clearLogs[0])+"；"+context,
				"安全或系统日志被清除，同时检出可疑持久化、进程或账户活动；核实维护变更")
		}
	}
	corrWindowsMemoryNetwork(r, Add)
	corrWindowsExecution(r.ExecArtifacts, suspicious, Add)
}

func corrWindowsMemoryNetwork(r *model.ScanResult, Add func(int, string, string, string)) {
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
		if shared.RiskRank(p.RiskLevel) >= shared.RiskRank(model.RiskMedium) &&
			!strings.Contains(reasons, memshell.MemAnomalyDowngraded) && shared.EventCategoryContains(reasons, memshell.WinStompSignal, "反射注入", "反射加载", "reflective PE") {
			note(p.PID, p.Name+" "+corrSample(reasons))
		}
	}
	for _, p := range r.Persistence {
		if shared.RiskRank(p.RiskLevel) < shared.RiskRank(model.RiskMedium) {
			continue
		}
		switch p.Category {
		case host.WinPipeCategory:
			if p.RiskLevel == model.RiskHigh {
				note(0, p.Category+" "+p.Name)
			}
		case host.WinDLLCategory:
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
		if !shared.IsPublicIP(c.RemoteAddr) || shared.RiskRank(c.RiskLevel) < shared.RiskRank(model.RiskMedium) {
			continue
		}
		endpoint := fmt.Sprintf("%s → %s:%d", c.ProcessName, c.RemoteAddr, c.RemotePort)
		if related := memory[c.PID]; related != "" {
			Add(85, category, corrSample(related)+"；"+endpoint, "同一进程出现内存或 DLL 异常与可疑外连")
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
			if item.Kind == "SMB" && shared.RiskRank(item.RiskLevel) >= shared.RiskRank(model.RiskMedium) {
				network = "SMB " + item.Value + " " + corrSample(item.Detail)
				break
			}
		}
	}
	if network != "" {
		Add(50, category, corrSample(memorySample)+"；"+network, "内存/C2 通道异常与可疑网络活动在同一主机出现；未证实同一进程")
	}
}

func corrWindowsExecution(artifacts []model.ExecArtifactItem, suspicious []string, Add func(int, string, string, string)) {
	const category = "Windows 落地执行与持久化/反取证关联"
	var candidate, context string
	for _, a := range artifacts {
		switch a.Source {
		case "ShimCache", "SRUM", "Prefetch", "RecentLNK", "Recent", "LNK", "JumpList", "Zone.Identifier", "$MFT", "USN日志":
		default:
			continue
		}
		if a.RiskLevel == "" || a.RiskLevel == model.RiskInfo || a.Name == "" || len(suspicious) == 0 {
			continue
		}
		detail := a.Source + " " + a.Name + " " + corrSample(a.Detail)
		if candidate == "" {
			candidate, context = detail, suspicious[0]
		}
		path := shared.WinEvidencePath(a.Name)
		if !corrWindowsDrivePath(path) {
			path, _, _ = strings.Cut(shared.WinEvidencePath(a.Detail), "；")
		}
		if !corrWindowsDrivePath(path) {
			continue
		}
		for _, s := range suspicious {
			if corrWindowsPathIn(shared.WinEvidencePath(s), path) {
				Add(75, category, detail+"；"+corrSample(s), "可疑取证工件与持久化或进程使用相同绝对路径；需核实时间")
				return
			}
		}
	}
	if candidate != "" {
		Add(45, category, candidate+"；"+corrSample(context), "可疑执行或反取证工件与持久化/进程异常同现，未确认属于同一文件")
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
