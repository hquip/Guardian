package mail

import (
	"path/filepath"
	"regexp"
	"strings"
)

func (c *mailCheck) coremailCompromise(root string) {
	if !c.installed(root) {
		return
	}
	path := filepath.Join(root, "conf", "coremail.cf")
	if b, ok := c.read(path, configLimit, false); ok {
		cfg := settings(b, false)
		for _, key := range []string{"trustip", "relayip"} {
			for _, address := range strings.FieldsFunc(cfg[key], func(r rune) bool {
				return r == ',' || r == ';' || r == ' ' || r == '\t'
			}) {
				if address == "*" || address == "0.0.0.0/0" || address == "::/0" {
					c.finding(path, "疑似开放中继", key+" 配置为信任任意网络", 75)
					break
				}
			}
		}
		if cfg["alwaysbcc"] != "" && !hasAny(strings.ToLower(cfg["alwaysbcc"]), "disabled") &&
			!strings.EqualFold(cfg["alwaysbcc"], "false") && cfg["alwaysbcc"] != "0" {
			c.finding(path, "静默密送配置", "AlwaysBcc 已设置；核实邮件副本目的地与授权", 45)
		}
		if strings.Contains(cfg["forward"], "@") || suspiciousCommand.MatchString(cfg["forward"]) {
			c.finding(path, "可疑邮件转发", "Forward 指向邮箱地址或可疑命令；请核实授权", 55)
		}
	}
	c.webshells(filepath.Join(root, "web", "webapp"), true)
	c.webshells(filepath.Join(root, "var", "jetty", "webapps"), true)
	c.spoolBacklog(filepath.Join(root, "var", "spool"))
}

var (
	coremailPeer = regexp.MustCompile(`(?:^|[\s,;\[])(?:clientip|client_ip|loginip|remoteip|ip)\s*[=:]\s*\[?([\da-f:.]+)`)
	coremailOK   = regexp.MustCompile(`\bcmd:1005\b.*\bret:[[:space:]]*0(?:\b|$)`)
)

func (c *mailCheck) coremailLogs(root string, w logWindow) {
	if !c.installed(root) {
		return
	}
	signals := mailSignals{check: c}
	dir := filepath.Join(root, "logs")
	for _, pattern := range []string{"mta_*.log*", "ms_*.log*", "ud_*.log*", "webmail*.log*", "udsvr.log*", "mta.log*"} {
		for _, path := range c.children(dir, pattern, false) {
			c.logRows(path, w, w.now.Location(), func(row logRow) {
				c.coremailLog(row, &signals)
			}, nil)
		}
	}
	signals.report()
}

func (c *mailCheck) coremailLog(row logRow, signals *mailSignals) {
	s := decodedLog(row.text)
	ip := ""
	if m := coremailPeer.FindStringSubmatch(s); m != nil {
		ip = ipKey(m[1])
	} else if m := bracketIP.FindStringSubmatch(s); m != nil {
		ip = ipKey(m[1])
	}
	switch {
	case hasAny(s, "auth fail", "login fail", "err_password"):
		signals.add(row, ip, "auth", 1)
	case hasAny(s, "auth success", "login success", "auth ok", "login ok") || coremailOK.MatchString(s):
		signals.add(row, ip, "success", 1)
	}
	if strings.Contains(s, "/mailsms/s?") && strings.Contains(s, "func=admin:appstate") && strings.Contains(s, "dumpconfig=/") {
		c.event(row, "可疑配置读取请求", "检测到读取服务器配置的请求指示符（CNVD-2019-16798）；请核对响应及访问授权", 75)
	}
	if hasAny(s, "setforward", "addfilter", "autoforward", "setadmin") {
		c.event(row, "转发、过滤或管理员更改", "发现转发、过滤器或管理员操作；请核实授权", 45)
	}
}
