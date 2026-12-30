package mail

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

func configLines(s string, continuation bool) []string {
	var lines []string
	for raw := range strings.SplitSeq(s, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if continuation && len(lines) > 0 && (raw[0] == ' ' || raw[0] == '\t') {
			lines[len(lines)-1] += " " + line
		} else {
			lines = append(lines, line)
		}
	}
	return lines
}

func settings(b []byte, continuation bool) map[string]string {
	out := make(map[string]string)
	for _, line := range configLines(string(b), continuation) {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if i := strings.Index(value, " #"); i >= 0 {
			value = strings.TrimSpace(value[:i])
		}
		out[strings.ToLower(strings.TrimSpace(key))] = strings.Trim(value, "\"'")
	}
	return out
}

var suspiciousCommand = regexp.MustCompile(`(?i)(?:/tmp/|/var/tmp/|/dev/shm/|(?:^|[/\s|=])(?:sh|bash|curl|wget|nc|ncat|python[23]?|perl)(?:\s|$))`)

func relayDecision(s string) (permits, rejects bool) {
	warn := false
	for _, word := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		switch word {
		case "warn_if_reject":
			warn = true
			continue
		case "permit":
			return true, false
		case "reject", "reject_unauth_destination", "defer_unauth_destination", "defer":
			if !warn {
				return false, true
			}
		}
		warn = false
	}
	return false, false
}

func (c *mailCheck) postfixCompromise(root, spool, aliases, postqueue string) {
	if !c.installed(root) {
		return
	}
	main := filepath.Join(root, "main.cf")
	var cfg map[string]string
	if b, ok := c.read(main, configLimit, false); ok {
		cfg = settings(b, true)
		for _, k := range []string{"always_bcc", "sender_bcc_maps", "recipient_bcc_maps"} {
			if cfg[k] != "" {
				c.finding(main, "静默密送配置", k+" 已设置；核实邮件副本的目的地与授权", 45)
			}
		}
		relayPermit, relayReject := relayDecision(cfg["smtpd_relay_restrictions"])
		recipientPermit, recipientReject := relayDecision(cfg["smtpd_recipient_restrictions"])
		if hasAny(cfg["mynetworks"], "0.0.0.0/0", "::/0", "::]/0") ||
			((relayPermit || recipientPermit) && !relayReject && !recipientReject) {
			c.finding(main, "疑似开放中继", "可信网段或 SMTP 中继策略允许未经限制的转发", 75)
		}
		if suspiciousCommand.MatchString(cfg["mailbox_command"]) {
			c.finding(main, "可疑投递命令", "mailbox_command 引用可疑解释器、程序或临时目录", 75)
		}
	}
	master := filepath.Join(root, "master.cf")
	if b, ok := c.read(master, configLimit, false); ok {
		for _, line := range configLines(string(b), true) {
			fields := strings.Fields(line)
			_, argv, hasArgv := strings.Cut(line, "argv=")
			if len(fields) >= 8 && fields[7] == "pipe" && hasArgv && suspiciousCommand.MatchString(argv) {
				c.finding(master, "可疑 pipe 传输", "服务 "+fields[0]+" 的 argv 引用可疑解释器、程序或临时目录", 75)
			}
		}
	}
	for _, path := range []string{aliases, filepath.Join(root, "aliases"), filepath.Join(root, "virtual")} {
		if path != "" {
			c.postfixAliases(path, cfg)
		}
	}
	for _, name := range []string{"transport", "header_checks", "sender_bcc*", "recipient_bcc*"} {
		for _, path := range c.children(root, name, false) {
			if strings.HasSuffix(path, ".db") {
				c.src.Unavailable(path, "仅检查文本映射源；不执行二进制映射查询")
				continue
			}
			c.read(path, configLimit, false)
		}
	}
	if postqueue != "" && c.postfixQueue(postqueue) {
		return
	}
	c.spoolBacklog(spool, "active", "deferred", "hold", "maildrop")
}

func (c *mailCheck) postfixAliases(path string, cfg map[string]string) {
	b, ok := c.read(path, configLimit, false)
	if !ok {
		return
	}
	local := strings.FieldsFunc(strings.ToLower(cfg["mydestination"]+" "+cfg["mydomain"]+" "+cfg["myhostname"]), func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	for _, line := range configLines(string(b), true) {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(fields[0], ":"))
		value := strings.TrimSpace(line[len(fields[0]):])
		if _, cmd, found := strings.Cut(value, "|"); found && suspiciousCommand.MatchString(strings.Trim(cmd, "\"' ")) {
			c.finding(path, "管道别名", "别名 "+name+" 将邮件交给可疑命令", 80)
		}
		user, domain, _ := strings.Cut(name, "@")
		if user != "root" && user != "postmaster" && user != "admin" {
			continue
		}
		for _, target := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			_, remote, hasDomain := strings.Cut(strings.Trim(target, "\"'<>"), "@")
			if !hasDomain || remote == "" || strings.EqualFold(remote, domain) || strings.EqualFold(remote, "localhost") {
				continue
			}
			internal := false
			for _, d := range local {
				if strings.EqualFold(d, remote) {
					internal = true
					break
				}
			}
			if !internal {
				c.finding(path, "特权别名转发", "特权别名 "+name+" 转发至未识别的本地域之外；核实授权", 45)
				break
			}
		}
	}
}

func (c *mailCheck) backlog(path string, n int) {
	if n >= sendThreshold {
		c.finding(path, "队列积压", fmt.Sprintf("发现至少 %d 封排队邮件；核实是否滥发或投递故障", n), 45)
	}
}

func (c *mailCheck) spoolBacklog(root string, queues ...string) {
	if root == "" {
		return
	}
	if len(queues) == 0 {
		queues = []string{""}
	}
	n := 0
	for _, queue := range queues {
		c.walk(filepath.Join(root, queue), func(_ string, entry fs.DirEntry) {
			if entry.Type().IsRegular() {
				n++
			}
		})
	}
	c.backlog(root, n)
}

func (c *mailCheck) postfixQueue(path string) bool {
	label := path + " -j"
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		c.src.MissingDep(label, "未发现 postqueue")
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-j")
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		c.fileError(label, err)
		return false
	}
	if err = cmd.Start(); err != nil {
		c.fileError(label, err)
		return false
	}
	b, err := io.ReadAll(io.LimitReader(pipe, configLimit+1))
	hit := len(b) > configLimit
	if hit {
		cancel()
	}
	waitErr := cmd.Wait()
	if err != nil || waitErr != nil && !hit {
		c.src.Unavailable(label, "postqueue 查询失败；尝试使用队列目录")
		return false
	}
	if hit {
		c.src.HitLimit(label, len(b), "达到命令输出上限")
		b = b[:bytes.LastIndexByte(b, '\n')+1]
	} else {
		c.src.Read(label, len(b), "")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	n := 0
	for {
		var msg struct {
			ID string `json:"queue_id"`
		}
		err := dec.Decode(&msg)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || msg.ID == "" {
			c.src.Unavailable(label, "无法解析队列输出；尝试使用队列目录")
			return false
		}
		n++
	}
	c.backlog(label, n)
	return !hit || n >= sendThreshold
}

var (
	postfixLine = regexp.MustCompile(`\bpostfix[^\s]*/(smtpd|smtp|qmgr|cleanup)\[\d+\]:\s+(?:([A-Za-z0-9]{5,}):\s+)?(.*)`)
	postfixUser = regexp.MustCompile(`\bsasl_username=([^,\s]+)`)
	postfixFrom = regexp.MustCompile(`\bfrom=<([^>]*)>`)
	postfixPeer = regexp.MustCompile(`(?:client=|\bfrom\s+|\bwarning:\s+)[^\s\[]*\[([\da-fA-F:.]+)\]`)
)

func postfixArchiveWindow(w logWindow, base, file string) logWindow {
	suffix, ok := strings.CutPrefix(strings.ToLower(file), strings.ToLower(base)+"-")
	if !ok {
		return w
	}
	date, _, _ := strings.Cut(suffix, ".")
	if at, err := time.ParseInLocation("20060102", date, w.now.Location()); err == nil {
		w.now = at
	}
	return w
}

func (c *mailCheck) postfixLogs(paths []string, w logWindow, other func(logRow)) {
	signals := mailSignals{check: c}
	var rows []logRow
	seen := make(map[string]bool)
	for _, base := range paths {
		dir, name := filepath.Dir(base), filepath.Base(base)
		sources := append([]string{base}, c.children(dir, name+".[0-9]*", false)...)
		sources = append(sources, c.children(dir, name+"-[0-9]*", false)...)
		for _, path := range sources {
			if seen[path] {
				continue
			}
			seen[path] = true
			if ext := strings.ToLower(filepath.Ext(path)); ext == ".bz2" || ext == ".xz" {
				c.src.Unavailable(path, "不支持此日志压缩格式")
				continue
			}
			c.logRows(path, postfixArchiveWindow(w, name, filepath.Base(path)), w.now.Location(), func(row logRow) {
				if postfixLine.MatchString(row.text) {
					if len(rows) < walkLimit {
						rows = append(rows, row)
					}
				} else if other != nil {
					other(row)
				}
			}, nil)
		}
	}
	if len(rows) == walkLimit {
		c.src.HitLimit(c.product+" SMTP 日志", len(rows), "达到日志关联行数上限")
	}
	parsePostfixRows(rows, &signals)
	signals.report()
}

func parsePostfixRows(rows []logRow, signals *mailSignals) {
	sortLogRows(rows)
	type envelope struct{ sender, user string }
	queue := make(map[string]envelope)
	for _, row := range rows {
		match := postfixLine.FindStringSubmatch(row.text)
		if match == nil {
			continue
		}
		component, id, text := match[1], match[2], match[3]
		if id == "warning" || id == "NOQUEUE" {
			text, id = id+": "+text, ""
		}
		lower := strings.ToLower(text)
		env := queue[id]
		if from := postfixFrom.FindStringSubmatch(text); id != "" && from != nil {
			env.sender = strings.ToLower(from[1])
			queue[id] = env
		}
		if user := postfixUser.FindStringSubmatch(text); user != nil {
			env.user = strings.ToLower(user[1])
			if id != "" {
				queue[id] = env
			}
		}
		if component == "smtpd" {
			peer := postfixPeer.FindStringSubmatch(text)
			ip := ""
			if peer != nil {
				ip = ipKey(peer[1])
			}
			switch {
			case hasAny(lower, "sasl login authentication failed", "sasl plain authentication failed"):
				signals.add(row, ip, "auth", 1)
			case strings.Contains(lower, "relay access denied"):
				signals.add(row, ip, "relay", 1)
			case strings.Contains(lower, "sasl_username="):
				signals.add(row, ip, "success", 1)
			}
		}
		if strings.Contains(lower, "status=sent") && (component == "smtp" || component == "smtpd") {
			key := env.user
			if key == "" {
				key = env.sender
			}
			signals.add(row, key, "sent", 1)
		}
		if component == "qmgr" && lower == "removed" {
			delete(queue, id)
		}
	}
}
