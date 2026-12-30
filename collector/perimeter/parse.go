package perimeter

import (
	"encoding/csv"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"guardian/collector/shared"
)

const (
	VPN      = "VPN"
	Firewall = "防火墙"
	Bastion  = "堡垒机"
	WAF      = "WAF"
)

func IsChannel(s string) bool {
	return s == VPN || s == Firewall || s == Bastion || s == WAF
}

type fields map[string]string

func fieldKey(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || unicode.IsSpace(r) {
			return -1
		}
		return unicode.ToLower(r)
	}, s)
}

func (f fields) get(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(f[k]); v != "" && v != "-" {
			return v
		}
	}
	return ""
}

func flatten(f fields, prefix string, m map[string]any, depth int) {
	if depth > 8 {
		return
	}
	for k, v := range m {
		key := prefix + fieldKey(k)
		switch x := v.(type) {
		case map[string]any:
			flatten(f, key, x, depth+1)
		case string:
			f[key] = x
		case json.Number:
			f[key] = string(x)
		case bool:
			f[key] = strconv.FormatBool(x)
		case []any:
			if key == "rulegrouplist" {
				f["managedrulematches"] = awsManagedMatches(x)
				continue
			}
			var values []string
			for _, entry := range x {
				switch elem := entry.(type) {
				case string:
					values = append(values, elem)
				case map[string]any:
					if key == "rulematches" || key == "nonterminatingmatchingrules" || key == "transactionmessages" || key == "messages" {
						details, _ := elem["ruleMatchDetails"].([]any)
						if key == "nonterminatingmatchingrules" && (elem["action"] == "CAPTCHA" || elem["action"] == "CHALLENGE") && len(details) == 0 {
							id, _ := elem["ruleId"].(string)
							kind, _ := elem["type"].(string)
							message, _ := elem["message"].(string)
							if !webAttack.MatchString(strings.Join([]string{id, kind, message}, " ")) {
								continue
							}
						}
						for _, field := range []string{"ruleId", "type", "message"} {
							if val, ok := elem[field].(string); ok {
								values = append(values, val)
							}
						}
					}
				}
			}
			f[key] = strings.Join(values, " ")
		}
	}
}

func awsManagedMatches(groups []any) string {
	var matches []string
	add := func(value any) {
		if rule, ok := value.(map[string]any); ok {
			if id, ok := rule["ruleId"].(string); ok && id != "" {
				matches = append(matches, id)
			}
		}
	}
	for _, group := range groups {
		m, ok := group.(map[string]any)
		if !ok {
			continue
		}
		add(m["terminatingRule"])
		for _, key := range []string{"nonTerminatingMatchingRules", "excludedRules"} {
			if rules, ok := m[key].([]any); ok {
				for _, rule := range rules {
					add(rule)
				}
			}
		}
	}
	return strings.Join(matches, " ")
}

var (
	kvPattern = regexp.MustCompile("([a-zA-Z][a-zA-Z0-9_.-]*)=(\"(?:\\\\.|[^\"\\\\])*\"|'[^']*'|[^\\s,]*)")
	kvStart   = regexp.MustCompile("(?:^|[ \\t])([a-zA-Z][a-zA-Z0-9_.-]*)=")
	sysTime   = regexp.MustCompile("^(?:<\\d{1,3}>)?(?:1 )?(\\d{4}[-/]\\d\\d[-/]\\d\\d[T ]\\d\\d:\\d\\d:\\d\\d(?:[.,]\\d+)?(?:Z|[+-]\\d\\d:?\\d\\d)?|[A-Z][a-z]{2} +\\d{1,2} \\d\\d:\\d\\d:\\d\\d)\\s+")
	sysTag    = regexp.MustCompile("^[^\\s]+\\s+(?:[\\w./-]+(?:\\[\\d+\\])?:(?:\\s+|$)|\\S+\\s+\\S+\\s+\\S+\\s+(?:-|(?:\\[(?:[^\\]\"\\\\]|\"(?:\\\\.|[^\"\\\\])*\")*\\])+)(?:\\s+|$))")
	openTime  = regexp.MustCompile("^[A-Z][a-z]{2} ([A-Z][a-z]{2} +\\d{1,2} \\d\\d:\\d\\d:\\d\\d \\d{4})\\s+")
	vpnUser   = regexp.MustCompile("(?i)(?:user(?:name)?\\s*[=:]\\s*|user(?:name)?\\s+|common name\\s*:\\s*)[<'\"\\[]?([\\w.@\\\\-]+)")
	asaUser   = regexp.MustCompile("(?i)User\\s*<([^>]+)>")
	ipText    = regexp.MustCompile("(?:\\d{1,3}\\.){3}\\d{1,3}|[0-9a-fA-F:]*:[0-9a-fA-F:]+")
	asaFlow   = regexp.MustCompile("(?i)for\\s+([^ :]+):(\\S+?)/(\\d+).*?\\bto\\s+([^ :]+):(\\S+?)/(\\d+)")
	modsecIP  = regexp.MustCompile("(?i)\\[client ([^\\]]+)\\]")
	apacheTS  = regexp.MustCompile("^\\[([^\\]]+)\\]")
)

func textFields(line string) (fields, string) {
	f := make(fields)
	if at := sysTime.FindStringSubmatch(line); at != nil {
		f["headertime"] = at[1]
	} else if at := openTime.FindStringSubmatch(line); at != nil {
		f["headertime"] = at[1]
	} else if at := apacheTS.FindStringSubmatch(line); at != nil && strings.Contains(line, "ModSecurity:") {
		f["headertime"] = at[1]
	}
	if pos := strings.Index(line, "CEF:"); pos >= 0 {
		if cols := cefColumns(line[pos:]); len(cols) == 8 {
			f["vendor"], f["product"], f["eventid"], f["event"], f["severity"] = cols[1], cols[2], cols[4], cols[5], cols[6]
			ext := cols[7]
			starts := kvStart.FindAllStringSubmatchIndex(ext, -1)
			for j, match := range starts {
				end := len(ext)
				if j+1 < len(starts) {
					end = starts[j+1][0]
				}
				f[fieldKey(ext[match[2]:match[3]])] = strings.NewReplacer("\\=", "=", "\\\\", "\\").Replace(strings.TrimSpace(ext[match[1]:end]))
			}
			return f, ""
		}
	}
	if strings.Count(line, ",") >= 14 {
		csvLine := line
		if h := sysTime.FindString(line); h != "" {
			if _, tail, ok := strings.Cut(line[len(h):], " "); ok && !strings.Contains(line[len(h):len(line)-len(tail)], ",") {
				csvLine = tail
			}
		}
		if parsed := panOSText(csvLine); parsed != nil {
			return parsed, ""
		}
	}
	for _, m := range kvPattern.FindAllStringSubmatch(line, -1) {
		f[fieldKey(m[1])] = strings.Trim(m[2], "'\"")
	}
	return f, line
}

func panOSText(line string) fields {
	first := strings.SplitN(line, ",", 5)
	if len(first) != 5 {
		return nil
	}
	switch strings.ToUpper(strings.Trim(first[3], "\"")) {
	case "THREAT", "TRAFFIC", "GLOBALPROTECT":
	default:
		return nil
	}
	r := csv.NewReader(strings.NewReader(line))
	r.LazyQuotes = true
	row, err := r.Read()
	if err != nil {
		return nil
	}
	return panOS(row)
}

func cefColumns(line string) []string {
	var cols []string
	var buf strings.Builder
	for j := 0; j < len(line); j++ {
		switch {
		case line[j] == '\\' && j+1 < len(line) && (line[j+1] == '|' || line[j+1] == '\\'):
			j++
			buf.WriteByte(line[j])
		case line[j] == '|':
			cols = append(cols, buf.String())
			buf.Reset()
			if len(cols) == 7 {
				return append(cols, line[j+1:])
			}
		default:
			buf.WriteByte(line[j])
		}
	}
	return nil
}

func panOS(row []string) fields {
	if len(row) > 28 && strings.EqualFold(row[3], "GLOBALPROTECT") {
		src := row[15]
		if src == "" || src == "0.0.0.0" {
			src = row[16]
		}
		return fields{"product": "GlobalProtect", "timestamp": row[6], "event": row[8], "subtype": row[9],
			"user": row[12], "src": src, "status": row[28]}
	}
	if len(row) <= 30 {
		return nil
	}
	switch strings.ToUpper(row[3]) {
	case "TRAFFIC", "THREAT":
	default:
		return nil
	}
	f := fields{"product": "PAN-OS firewall", "timestamp": row[6], "type": row[3], "subtype": row[4], "src": row[7],
		"dst": row[8], "srczone": row[16], "dstzone": row[17], "dpt": row[25], "action": row[30]}
	if strings.EqualFold(row[3], "TRAFFIC") && len(row) > 32 {
		f["bytessent"] = row[32]
	}
	if strings.EqualFold(row[3], "THREAT") && len(row) > 34 {
		f["severity"] = row[34]
	}
	return f
}

type record struct {
	at                                time.Time
	channel, user, target, device     string
	src, dst                          netip.Addr
	port                              int
	bytes                             int64
	failure, login, allowed, blocked  bool
	inbound, outbound, threat         bool
	change, attack, scanner, transfer bool
	commandRisk                       string
}

func logTime(f fields, now time.Time) (time.Time, bool) {
	s := f.get("timestamp", "datetime", "eventtime", "timegenerated", "datecreated", "starttime", "receivetime", "accesslogtimestamp",
		"transactiontime", "transactiontimestamp", "transactiontimestring", "rt", "start")
	if s == "" {
		if d := f.get("date"); d != "" && f.get("time") != "" {
			s = d + " " + f.get("time") + f.get("tz", "timezone")
		} else {
			s = f.get("time", "date")
		}
	}
	if s != "" {
		if at, ok := parseLogTime(s, now); ok {
			return at, true
		}
	}
	if header := f.get("headertime"); header != "" {
		return parseLogTime(header, now)
	}
	return time.Time{}, s == ""
}

func parseLogTime(s string, now time.Time) (time.Time, bool) {
	if ts, err := strconv.ParseInt(s, 10, 64); err == nil && ts > 0 {
		switch {
		case ts >= 1e18:
			return time.Unix(0, ts), true
		case ts >= 1e15:
			return time.UnixMicro(ts), true
		case ts >= 1e12:
			return time.UnixMilli(ts), true
		case ts >= 1e9:
			return time.Unix(ts, 0), true
		}
	}
	s = strings.Trim(s, "[]")
	if t, ok := shared.ParseFlexTime(s); ok {
		if t.After(now.Add(24*time.Hour)) && len(s) > 0 && unicode.IsLetter(rune(s[0])) {
			t = t.AddDate(-1, 0, 0)
		}
		return t, true
	}
	for _, layout := range []string{"2006-01-02 15:04:05-0700", "2006-01-02 15:04:05Z07:00", "Jan 2 15:04:05 2006", "Jan 2 2006 15:04:05", "Mon Jan 2 15:04:05.999999 2006", "2006-01-02 15:04:05 MST"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func ipAddress(raw string) netip.Addr {
	if ap, err := netip.ParseAddrPort(raw); err == nil {
		return ap.Addr().Unmap().WithZone("")
	}
	return shared.CorrelationIP(raw)
}

var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

func IsExternal(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !carrierNAT.Contains(ip)
}

func contains(s string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

func channelName(s string) string {
	switch {
	case contains(s, "openvpn", "anyconnect", "forticlient", "fortissl", "ssl-vpn", "sslvpn", "vpn", "globalprotect", "sangfor", "pulse secure", "pulse_secure", "pulse connect secure"):
		return VPN
	case contains(s, "jumpserver", "teleport", "bastion", "堡垒机", "session.command", "session.upload", "session.download"):
		return Bastion
	case contains(s, "modsecurity", "safeline", "雷池", "cloudflare", "waf", "web application firewall"):
		return WAF
	case contains(s, "firewall", "防火墙", "fortigate", "pan-os", "palo alto", "paloalto", "%asa-", "cisco asa", "iptables", "nftables", "netfilter", "ufw", "utm", "traffic"):
		return Firewall
	}
	return ""
}

var (
	asaVPN       = regexp.MustCompile("(?i)%ASA-\\d-(?:1130(?:04|05|12|13|15|16|19|39)|716\\d{3}|722\\d{3})\\b")
	failPattern  = regexp.MustCompile("(?i)(?:auth[a-z _-]*(?:fail|denied|error)|(?:login|log[ -]?in|authentication|auth)[_ -]*(?:failure|failed|fail|denied|error)|(?:failure|failed|denied)[_ -]*(?:login|authentication)|invalid credentials|tunnel-up-fail)")
	loginPattern = regexp.MustCompile("(?i)(?:logged[ _-]?in|login[_ -]?(?:success|succeeded|ok|accepted)|authentication[_ -]?(?:success|succeeded|ok)|authenticated|tunnel-up|peer connection initiated|svc session established)")
	highCommand  = regexp.MustCompile("(?i)(?:\\brm\\s+-[a-z]*r[a-z]*f|\\brm\\s+-[a-z]*f[a-z]*r|\\bchmod\\s+(?:[a-z]*\\+s|[2467][0-7]{3})\\b|\\b(?:useradd|passwd|mysqldump|mimikatz|procdump)(?:\\.exe)?\\b|\\b(?:curl|wget)\\b[^;\\n]*\\|\\s*(?:(?:/bin/)?(?:ba|da|z)?sh)\\b|\\bnc\\s+-e\\b|/dev/tcp/|\\bbase64\\s+(?:-d|--decode)\\b|/etc/shadow\\b|\\bhistory\\s+-c\\b|\\biptables\\s+-F\\b)")
	webAttack    = regexp.MustCompile("(?i)(?:(?:\\b|_)sqli(?:\\b|_)|sql[-_ ]?injection|\\brce\\b|remote[-_ ]?code[-_ ]?execution|\\bcmdi\\b|command[-_ ]?injection|web[-_ ]?shell|deserializ|\\bssrf\\b|path[-_ ]?traversal|\\blfi\\b|\\bxxe\\b|\\bjndi\\b|log4j|log4shell|(?:^|[^\\d])(?:930[0-9]{3}|932[0-9]{3}|942[0-9]{3})(?:$|[^\\d]))")
)

func normalize(f fields, raw, hint string, now time.Time) (record, bool) {
	id := strings.ToLower(f.get("product", "device", "devicetype", "channel", "source", "service", "provider", "application", "vendor", "auditdataproducer") + " " +
		f.get("type") + " " + f.get("subtype", "category", "eventtype"))
	ev := strings.ToLower(f.get("action", "act", "outcome", "decision", "disposition", "wafaction", "responseaction"))
	status := strings.ToLower(f.get("status", "result", "loginstatus", "success"))
	message := f.get("message", "msg", "description", "rulemessage", "attacktype", "rulecategory", "attackcategory", "reason", "logdesc")
	name := strings.ToLower(strings.Join([]string{f.get("event", "eventname", "operation", "eventtype", "code"), f.get("subtype"), f.get("type"), f.get("logdesc"), message, raw}, " "))
	r := record{channel: channelName(id), device: filepath.Base(hint)}
	if r.channel == "" {
		r.channel = channelName(strings.ToLower(hint))
	}
	if r.channel == "" {
		r.channel = channelName(name)
	}
	if asaVPN.MatchString(raw) {
		r.channel = VPN
	}
	if r.channel == "" {
		switch {
		case f.get("httprequestclientip", "terminatingruleid", "transactionclientip", "ruleid", "attacktype", "attackcategory") != "":
			r.channel = WAF
		case f.get("command", "input", "asset") != "":
			r.channel = Bastion
		case f.get("dpt", "dstport", "destinationport", "sentbyte", "bytessent", "cfgpath") != "":
			r.channel = Firewall
		}
	}
	if r.channel == "" {
		return record{}, false
	}
	at, ok := logTime(f, now)
	if !ok {
		return record{}, false
	}
	r.at = at
	r.src = ipAddress(f.get("sourceip", "srcip", "src", "sourceaddress", "clientip", "clientaddr", "remoteip", "remoteaddr", "remip", "rhost", "transactionremoteaddress",
		"addr.remote", "addrremote", "peerip", "httpclientip", "httprequestclientip", "transactionclientip", "ipaddress", "realip", "source.ip", "ip"))
	r.dst = ipAddress(f.get("destinationip", "dstip", "dst", "dstaddr", "destinationaddress", "targetip"))
	r.user = f.get("username", "user", "account", "srcuser", "suser", "duser", "commonname", "operator", "principal", "login", "sourceuser")
	r.target = f.get("target", "targethost", "hostname", "asset", "serverid", "server", "serveraddr", "dsthost", "destinationhostname")
	if r.target == "" && r.dst.IsValid() {
		r.target = r.dst.String()
	}
	r.port, _ = strconv.Atoi(f.get("destinationport", "dstport", "dpt", "targetport", "destport", "port"))
	r.bytes, _ = strconv.ParseInt(f.get("bytessent", "sentbyte", "outbytes", "bytesout", "transferbytes", "filesize", "size", "bytes"), 10, 64)
	if raw != "" && !r.src.IsValid() {
		var tail = raw
		if h := sysTime.FindString(raw); h != "" {
			tail = raw[len(h):]
			peer, _, _ := strings.Cut(tail, " ")
			if endpoint, err := netip.ParseAddrPort(peer); r.channel == VPN && err == nil {
				r.src = endpoint.Addr().Unmap().WithZone("")
			} else if header := sysTag.FindString(tail); header != "" {
				tail = tail[len(header):]
			}
		} else if h := openTime.FindString(raw); h != "" {
			tail = raw[len(h):]
		}
		if m := asaFlow.FindStringSubmatch(tail); r.channel == Firewall && m != nil {
			r.src, r.dst = ipAddress(m[2]), ipAddress(m[5])
			r.port, _ = strconv.Atoi(m[6])
			f["srczone"], f["dstzone"] = m[1], m[4]
		} else if m := modsecIP.FindStringSubmatch(tail); r.channel == WAF && m != nil {
			r.src = ipAddress(m[1])
		} else if !r.src.IsValid() && (r.channel == VPN || r.channel == Bastion || r.channel == WAF) {
			for _, m := range ipText.FindAllString(tail, -1) {
				if r.src = ipAddress(m); r.src.IsValid() {
					break
				}
			}
		}
	}
	if r.user == "" && (r.channel == VPN || r.channel == Bastion) {
		if m := asaUser.FindStringSubmatch(raw); m != nil {
			r.user = m[1]
		} else if m := vpnUser.FindStringSubmatch(raw); m != nil {
			r.user = m[1]
		}
	}
	switch ev {
	case "allow", "allowed", "accept", "accepted", "permit", "pass", "passed", "monitor", "detect", "log", "alert", "count",
		"passthrough", "accept_action", "close":
		r.allowed = true
	case "timeout":
		r.allowed = r.channel == Firewall
	case "block", "blocked", "block-url", "deny", "denied", "drop", "dropped", "reject", "rejected", "reset-client", "reset-server", "reset-both", "challenge", "managed_challenge", "js_challenge", "captcha":
		r.blocked = true
	default:
		r.blocked = contains(name, "[ufw block]", "[ufw reject]", "access denied with code", " denied ", " dropped ", "drop: ", "deny: ")
		r.allowed = !r.blocked && contains(name, "[ufw allow]", " built inbound ", " built outbound ", " permitted ", "detection only")
	}
	switch r.channel {
	case VPN, Bastion:
		auth := contains(name+" "+ev, "login", "auth", "tunnel", "log in", "log-in", "logon")
		r.failure = failPattern.MatchString(name+" "+ev) || auth && contains(status+" "+ev, "fail", "error", "denied", "invalid", "false") ||
			contains(name, "user authentication failed", "auth_failed", "auth username/password verification failed", "aaa user authentication rejected", "113015:", "113005:")
		r.login = !r.failure && (loginPattern.MatchString(name+" "+ev) || auth && contains(status+" "+ev, "success", "accepted", "allow", "true") ||
			contains(name, "username/password authentication succeeded", "113004:", "113012:"))
		if strings.EqualFold(f.get("product"), "GlobalProtect") && strings.Contains(name, "gateway-tunnel-latency") {
			r.login, r.failure = false, false
		}
		if r.channel == Bastion {
			cmd := f.get("command", "cmd", "input", "execcommand", "sessioncommand")
			if cmd == "" && contains(name+" "+ev, "command", "exec") {
				cmd = f.get("message", "msg")
				if cmd == "" {
					cmd = raw
				}
			}
			r.commandRisk = highCommand.FindString(cmd)
			r.transfer = contains(name+" "+ev, "upload", "download", "file transfer", "file_transfer", "scp", "sftp")
			r.change = contains(name+" "+ev, "role.update", "role.create", "role.delete", "privilege change", "privilege_change", "policy change", "policy_change", "asset.update", "asset.create", "asset.delete", "grant permission", "permission_update")
		}
	case Firewall:
		direction := strings.ToLower(f.get("direction", "flowdirection"))
		from := strings.ToLower(f.get("srczone", "srcintfrole", "srcinterface", "srcintf"))
		to := strings.ToLower(f.get("dstzone", "dstintfrole", "dstinterface", "dstintf"))
		r.inbound = direction == "inbound" || direction == "incoming" || contains(name, " built inbound ") || externalZone(from) && !externalZone(to)
		r.outbound = direction == "outbound" || direction == "outgoing" || contains(name, " built outbound ") || externalZone(to) && !externalZone(from)
		if !r.inbound && !r.outbound {
			r.inbound = IsExternal(r.src) && r.dst.IsPrivate()
			r.outbound = r.src.IsPrivate() && IsExternal(r.dst)
		}
		r.threat = contains(name+" "+id+" "+ev, "ips", "utm", "threat", "intrusion") && highSeverity(f.get("severity", "threatseverity", "level", "priority", "crlevel"))
		policy := contains(name+" "+strings.ToLower(f.get("cfgpath", "objecttype")), "firewall.policy", "firewall policy", "security policy", "policy change", "policy_change", "rule change", "acl change", "configuration change")
		r.change = policy && contains(name+" "+ev, "edit", "delete", "clear", "disable", "modify", "add", "update", "change", "flush", "commit")
	case WAF:
		ruleID := strings.ToLower(f.get("ruleid", "rule", "terminatingruleid"))
		matches := strings.TrimSpace(f.get("rulematches", "nonterminatingmatchingrules", "transactionmessages", "messages") + " " + f.get("managedrulematches"))
		auditMessages := strings.ToLower(f.get("auditdatamessages"))
		if strings.Contains(auditMessages, "access denied with code") {
			r.blocked, r.allowed = true, false
		} else if strings.EqualFold(f.get("auditdataenginemode"), "DETECTION_ONLY") && !r.blocked {
			r.allowed = true
		}
		rule := strings.ToLower(strings.Join([]string{ruleID, matches, auditMessages, f.get("attacktype", "attackcategory", "rulecategory"), message}, " "))
		match := strings.ToLower(f.get("attack", "attackmatched", "matched"))
		r.attack = webAttack.MatchString(rule+" "+name) || match == "true" || match == "1" ||
			contains(name, "attack matched", "attack detected", "waf match", "malicious request", "modsecurity: warning") ||
			(matches != "" || ruleID != "" && !contains(ruleID, "default_action", "default action") &&
				(r.blocked || ruleID == strings.ToLower(f.get("ruleid"))))
		r.threat = webAttack.MatchString(rule+" "+name) || highSeverity(f.get("severity", "level", "priority"))
		r.scanner = contains(strings.ToLower(f.get("useragent", "httpuseragent", "clientrequestuseragent"))+" "+rule+" "+name, "scanner", "sqlmap", "nikto", "nuclei", "acunetix", "nessus", "masscan", "zgrab", "wpscan")
	}
	if !r.src.IsValid() && !r.dst.IsValid() && r.user == "" && !r.failure && !r.login && !r.change && !r.attack && !r.threat &&
		r.commandRisk == "" && !r.transfer && !r.scanner && f.get("event", "eventname", "action", "type", "message", "msg") == "" && channelName(name) == "" {
		return record{}, false
	}
	r.user, r.target, r.commandRisk = clean(r.user), clean(r.target), clean(r.commandRisk)
	return r, true
}

func externalZone(s string) bool {
	return contains(s, "untrust", "outside", "internet", "external", "wan")
}

func highSeverity(s string) bool {
	switch strings.ToLower(s) {
	case "high", "critical", "emergency", "alert", "severe", "fatal", "8", "9", "10":
		return true
	}
	return false
}
