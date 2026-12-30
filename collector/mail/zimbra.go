package mail

import (
	"path/filepath"
	"regexp"
	"strings"
)

func (c *mailCheck) zimbraCompromise(root string) {
	if !c.installed(root) {
		return
	}
	for _, app := range []string{"zimbra", "zimbraAdmin", "service", "zimlet"} {
		c.webshells(filepath.Join(root, "jetty", "webapps", app), true)
	}
	c.postfixCompromise(filepath.Join(root, "common", "conf"), filepath.Join(root, "data", "postfix", "spool"), "", "")
}

var zimbraPeer = regexp.MustCompile(`(?:\[|[\s;])(oip|ip)=([\da-f:.]+)\b`)

func zimbraIP(s string) string {
	var fallback string
	for _, m := range zimbraPeer.FindAllStringSubmatch(s, -1) {
		ip := ipKey(m[2])
		if m[1] == "oip" && ip != "" {
			return ip
		}
		if m[1] == "ip" && fallback == "" {
			fallback = ip
		}
	}
	return fallback
}

func (c *mailCheck) zimbraAudit(row logRow, signals *mailSignals) {
	s := strings.ToLower(row.text)
	if strings.Contains(s, "cmd=auth;") {
		switch {
		case strings.Contains(s, "authentication failed"):
			signals.add(row, zimbraIP(s), "auth", 1)
		case !hasAny(s, "error=", "failed", "failure") && hasAny(s, "account=", "name="):
			signals.add(row, zimbraIP(s), "success", 1)
		}
	}
	if hasAny(s, "zimbraprefmailforwardingaddress", "modifyfilterrulesrequest", "grantrightrequest",
		"cmd=modifyfilterrules", "cmd=grantright") {
		c.event(row, "转发、过滤规则或授权更改", "发现转发地址、过滤器或权限操作；请核实授权", 45)
	}
}

func (c *mailCheck) zimbraHTTP(row logRow, autodiscover map[string]logRow) {
	s := decodedLog(row.text)
	ip := zimbraIP(s)
	if ip == "" {
		if host, _, _ := strings.Cut(s, " "); host != "" {
			ip = ipKey(host)
		}
	}
	switch {
	case strings.Contains(s, "/service/extension/backup/mboximport"):
		c.event(row, "可疑邮箱导入请求", "发现 mboximport 请求；核实管理员授权及落盘痕迹（CVE-2022-27925/37042）", 45)
	case strings.Contains(s, "/autodiscover/autodiscover.xml"):
		if strings.Contains(s, "/service/proxy") {
			c.event(row, "可疑 Autodiscover 代理请求", "Autodiscover 与代理端点相关联（CVE-2019-9670 相关线索）", 75)
		} else if ip != "" {
			autodiscover[ip] = row
		}
	case strings.Contains(s, "/service/proxy"):
		if before, ok := autodiscover[ip]; ok && !row.at.IsZero() && !before.at.IsZero() && row.at.Sub(before.at) <= burstDuration {
			c.event(row, "可疑 Autodiscover 代理请求", "同一来源访问 Autodiscover 后请求代理端点（CVE-2019-9670 相关线索）", 65)
			delete(autodiscover, ip)
		}
	case strings.Contains(s, "fileuploadservlet") && strings.Contains(s, "received upload") &&
		hasAny(s, ".cpio,", ".cpio ", ".tar,", ".tar ", ".tar.gz,", ".tgz,"):
		c.event(row, "可疑归档上传", "发现 CPIO/TAR 上传；请结合 Amavis 和 WebShell 证据核实（CVE-2022-41352）", 45)
	default:
		c.zimbraArchive(row, s)
	}
}

func (c *mailCheck) zimbraArchive(row logRow, s string) {
	if hasAny(s, "amavis", "cpio") && hasAny(s, "symlink", "symbolic link", "path traversal") && hasAny(s, ".cpio", ".tar", "cpio:") {
		c.event(row, "可疑归档解包日志", "归档解包报告异常路径或符号链接（CVE-2022-41352）", 75)
	}
}

func (c *mailCheck) zimbraLogs(root string, w logWindow) {
	if !c.installed(root) {
		return
	}
	dir := filepath.Join(root, "log")
	signals := mailSignals{check: c}
	var http []logRow
	for _, pattern := range []string{"audit.log*", "mailbox.log*", "access_log*"} {
		for _, path := range c.children(dir, pattern, false) {
			c.logRows(path, w, w.now.Location(), func(row logRow) {
				if pattern == "audit.log*" {
					c.zimbraAudit(row, &signals)
				}
				if pattern != "audit.log*" && hasAny(decodedLog(row.text), "autodiscover", "/service/proxy", "mboximport", "fileuploadservlet", "amavis", "cpio") {
					if len(http) < walkLimit {
						http = append(http, row)
					}
				}
			}, nil)
		}
	}
	if len(http) == walkLimit {
		c.src.HitLimit(dir, len(http), "达到日志关联行数上限")
	}
	sortLogRows(http)
	autodiscover := make(map[string]logRow)
	for _, row := range http {
		c.zimbraHTTP(row, autodiscover)
	}
	signals.report()
	mta := []string{filepath.Join(dir, "zimbra.log")}
	if root == "/opt/zimbra" {
		mta = append(mta, "/var/log/zimbra.log")
	}
	c.postfixLogs(mta, w, func(row logRow) {
		c.zimbraArchive(row, decodedLog(row.text))
	})
}
