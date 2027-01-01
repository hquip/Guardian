package mail

import (
	"bufio"
	"encoding/csv"
	"encoding/xml"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
)

func (c *mailCheck) exchangeRoots(roots []string) []string {
	if len(roots) == 0 {
		c.installed("")
	}
	var found []string
	seen := make(map[string]bool)
	for _, root := range roots {
		if root == "" {
			continue
		}
		root = filepath.Clean(root)
		key := strings.ToLower(root)
		if !seen[key] && c.installed(root) {
			found = append(found, root)
		}
		seen[key] = true
	}
	return found
}

func (c *mailCheck) exchangeCompromise(r mailRoots) {
	roots := c.exchangeRoots(r.exchange)
	for _, root := range roots {
		c.exchangeAgents(root)
		for _, rel := range []string{"FrontEnd/HttpProxy/owa/auth", "FrontEnd/HttpProxy/ecp/auth", "ClientAccess/Owa/auth", "ClientAccess/exchweb/ews"} {
			c.webshells(filepath.Join(root, filepath.FromSlash(rel)), false)
		}
	}
	if r.iis != "" && len(roots) != 0 {
		c.webshells(filepath.Join(r.iis, "wwwroot", "aspnet_client"), false)
	}
}

func exchangePath(s string) string {
	return path.Clean(strings.ToLower(strings.ReplaceAll(s, `\`, "/")))
}

func (c *mailCheck) exchangeAgents(root string) {
	for _, name := range []string{"agents.config", "fetagents.config"} {
		c.exchangeAgentFile(root, filepath.Join(root, "TransportRoles", "Shared", name))
	}
}

func (c *mailCheck) exchangeAgentFile(root, path string) {
	b, ok := c.read(path, configLimit, false)
	if !ok {
		return
	}
	var config struct {
		XMLName xml.Name `xml:"configuration"`
		Agents  []struct {
			Name     string `xml:"name,attr"`
			Enabled  string `xml:"enabled,attr"`
			Assembly string `xml:"assemblyPath,attr"`
			Factory  string `xml:"classFactory,attr"`
		} `xml:"mexRuntime>agentList>agent"`
	}
	if err := xml.Unmarshal(b, &config); err != nil {
		c.src.Unavailable(path, "无法解析 Exchange 传输代理 XML")
		return
	}
	for _, agent := range config.Agents {
		if !strings.EqualFold(agent.Enabled, "true") {
			continue
		}
		assembly := strings.TrimSpace(agent.Assembly)
		if len(assembly) >= len("%ExchangeInstallPath%") && strings.EqualFold(assembly[:len("%ExchangeInstallPath%")], "%ExchangeInstallPath%") {
			assembly = root + "/" + assembly[len("%ExchangeInstallPath%"):]
		}
		norm := exchangePath(assembly)
		base := exchangePath(root)
		if !strings.HasPrefix(norm, base+"/") && !strings.HasPrefix(norm, "/") && !strings.Contains(norm, ":") {
			norm = exchangePath(base + "/" + norm)
		}
		publishedName := strings.HasPrefix(filepath.Base(filepath.FromSlash(norm)), "microsoft.exchange.") && strings.HasSuffix(norm, ".dll") &&
			strings.HasPrefix(strings.ToLower(agent.Factory), "microsoft.exchange.")
		outsideBase := !strings.HasPrefix(norm, base+"/")
		rel := "/" + strings.TrimPrefix(norm, base+"/")
		if outsideBase || hasAny(rel, "/temp/", "/users/", "/public/", "/programdata/") || !publishedName {
			c.finding(path, "可疑传输代理 "+agent.Name, "已启用的传输代理指向安装目录外、临时位置或非 Exchange 命名的程序集；请核实发布者（T1505.002）", 75)
		}
	}
}

var (
	proxyLogonBackend = regexp.MustCompile(`(?i)(?:^|[;,\s])ServerInfo~[^;,\s]*/(?:ecp|ews|mapi|autodiscover)[/?]`)
	disableAdminAudit = regexp.MustCompile(`(?:^|[\s,;"'(])(?:-adminauditlogenabled(?:\s*[:=]\s*|\s+)|adminauditlogenabled\s*=\s*)(?:\$?false|"\$?false"|'\$?false')(?:$|[\s,;"')\]}])`)
)

func decodedLog(s string) string {
	if d, err := url.PathUnescape(s); err == nil {
		s = d
	}
	return strings.ToLower(s)
}

func (c *mailCheck) exchangeHTTP(row logRow) {
	s := decodedLog(row.text)
	hasAuto := strings.Contains(s, "/autodiscover/autodiscover.json")
	switch {
	case hasAny(s, "x-anonresource-backend", "x-beresource") || proxyLogonBackend.MatchString(s):
		c.event(row, "ProxyLogon 可疑后端路由", "检测到异常 Exchange 后端路由指示符（CVE-2021-26855）", 75)
	case strings.Contains(s, "/ecp/ddi/ddiservice.svc/setobject") && strings.Contains(s, "oabvirtualdirectory") &&
		strings.Contains(s, "externalurl") && hasAny(s, "<script", "javascript:", "<%"):
		c.event(row, "ProxyLogon OAB 外部 URL 注入", "OAB ExternalUrl 含脚本指示符（CVE-2021-27065）", 85)
	case hasAuto && strings.Contains(s, "/powershell"):
		c.event(row, "ProxyShell / ProxyNotShell 可疑 PowerShell 路由", "Autodiscover 路由指向 PowerShell；单行日志无法区分两条攻击链", 80)
	case hasAuto && strings.Contains(s, "@") && hasAny(s, "/mapi/nspi/", "/mapi/emsmdb", "/ews/exchange.asmx", "x-rps-cat"):
		c.event(row, "ProxyShell 可疑 Autodiscover 路由", "Autodiscover 路由包含异常邮箱地址与 Exchange 后端路径（CVE-2021-34473）", 75)
	}
}

func (c *mailCheck) exchangeAudit(row logRow) {
	s := decodedLog(row.text)
	webFile := hasAny(s, ".aspx", ".ashx", ".asmx", ".asp")
	switch {
	case strings.Contains(s, "reset-oabvirtualdirectory") && webFile:
		c.event(row, "ProxyLogon 可疑 OAB 文件写入", "Reset-OabVirtualDirectory 指向 Web 脚本（CVE-2021-27065）", 85)
	case strings.Contains(s, "new-mailboxexportrequest") && webFile:
		c.event(row, "ProxyShell 可疑邮箱导出", "邮箱导出目标是 Web 脚本（CVE-2021-31207）", 85)
	case strings.Contains(s, "set-adminauditlogconfig") && disableAdminAudit.MatchString(s):
		c.event(row, "关闭管理员审计", "管理员审计日志被配置为关闭；请核实变更授权", 75)
	case hasAny(s, "new-inboxrule", "set-inboxrule") && hasAny(s, "forwardto", "forwardasattachmentto", "redirectto", "deletemessage"):
		c.event(row, "邮箱规则更改", "规则包含转发、重定向或删除操作；请核实变更授权", 45)
	case strings.Contains(s, "set-mailbox") && strings.Contains(s, "forwardingsmtpaddress"):
		c.event(row, "邮箱 SMTP 转发更改", "设置了邮箱 SMTP 转发参数；请核实变更授权", 45)
	case hasAny(s, "new-transportrule", "add-mailboxpermission", "new-managementroleassignment", "add-managementroleassignment"):
		c.event(row, "传输规则或权限变更", "检测到管理员规则、邮箱权限或管理角色更改；请核实变更授权", 45)
	}
}

func (c *mailCheck) messageTracking(path string, w logWindow, s *mailSignals) {
	columns := map[string]int{}
	configure := func(line string) {
		if fields, ok := strings.CutPrefix(line, "#Fields:"); ok {
			clear(columns)
			for i, name := range strings.Split(fields, ",") {
				columns[strings.ToLower(strings.TrimSpace(name))] = i
			}
		}
	}
	if info, ok := c.stat(path, false); ok && info.Size() > logLimit {
		f, err := os.Open(path)
		if err != nil {
			c.fileError(path, err)
			return
		}
		sc := bufio.NewScanner(io.LimitReader(f, 64<<10))
		for sc.Scan() {
			line := strings.TrimPrefix(sc.Text(), "\ufeff")
			if !strings.HasPrefix(line, "#") {
				break
			}
			configure(line)
		}
		if err := sc.Err(); err != nil {
			c.fileError(path, err)
		}
		f.Close()
	} else if !ok {
		return
	}
	c.logRows(path, w, time.UTC, func(row logRow) {
		values, err := csv.NewReader(strings.NewReader(row.text)).Read()
		if err != nil {
			return
		}
		field := func(name string) string {
			if i, ok := columns[name]; ok && i < len(values) {
				return values[i]
			}
			return ""
		}
		if strings.EqualFold(field("event-id"), "send") && strings.EqualFold(field("source"), "smtp") {
			n, _ := strconv.Atoi(field("recipient-count"))
			s.add(row, strings.ToLower(field("sender-address")), "sent", max(1, min(n, sendThreshold)))
		}
	}, configure)
	if len(columns) == 0 {
		c.src.Unavailable(path, "邮件跟踪日志缺少字段定义")
	}
}

func (c *mailCheck) exchangeAuditXML(path string, w logWindow) {
	b, ok := c.read(path, configLimit, false)
	if !ok {
		return
	}
	var report struct {
		XMLName xml.Name `xml:"SearchResults"`
		Events  []struct {
			Cmdlet    string `xml:"Cmdlet,attr"`
			Date      string `xml:"RunDate,attr"`
			Succeeded string `xml:"Succeeded,attr"`
			Params    []struct {
				Name  string `xml:"Name,attr"`
				Value string `xml:"Value,attr"`
			} `xml:"CmdletParameters>Parameter"`
		} `xml:"Event"`
	}
	if err := xml.Unmarshal(b, &report); err != nil {
		c.src.Unavailable(path, "无法解析 Exchange 管理员审计 XML")
		return
	}
	invalidTime := false
	for _, event := range report.Events {
		if strings.EqualFold(event.Succeeded, "false") {
			continue
		}
		at, _ := shared.ParseFlexTime(event.Date)
		if !w.cutoff.IsZero() && at.IsZero() {
			invalidTime = true
			continue
		}
		if !at.IsZero() && at.Before(w.cutoff) {
			continue
		}
		var command strings.Builder
		command.WriteString(event.Cmdlet)
		for _, p := range event.Params {
			command.WriteString(" -" + p.Name + " " + p.Value)
		}
		c.exchangeAudit(logRow{path: path, text: command.String(), at: at})
	}
	if invalidTime {
		c.src.Unavailable(path, "部分审计事件时间无法识别，未纳入时间窗口")
	}
}

func (c *mailCheck) exchangeLogs(r mailRoots, w logWindow) {
	roots := c.exchangeRoots(r.exchange)
	signals := mailSignals{check: c}
	for _, root := range roots {
		logs := filepath.Join(root, "Logging")
		for _, folder := range []string{"Ecp", "AutoDiscover", "PowerShell", "Owa", "Mapi", "Ews"} {
			for _, p := range c.children(filepath.Join(logs, "HttpProxy", folder), "*.log", false) {
				c.logRows(p, w, time.UTC, c.exchangeHTTP, nil)
			}
		}
		for _, sub := range []string{"LocalPowerShell", "RemotePowerShell", "Powershell-Proxy"} {
			for _, p := range c.children(filepath.Join(logs, "CmdletInfra", sub, "Cmdlet"), "*.log", false) {
				c.logRows(p, w, time.UTC, c.exchangeAudit, nil)
			}
		}
		for _, sub := range []string{"AdminAuditLog", "MailboxAuditLog", "ECP/Server"} {
			dir := filepath.Join(logs, filepath.FromSlash(sub))
			for _, p := range c.children(dir, "*.log", false) {
				c.logRows(p, w, time.UTC, func(row logRow) {
					c.exchangeAudit(row)
					c.exchangeHTTP(row)
				}, nil)
			}
		}
		for _, p := range c.children(filepath.Join(logs, "AdminAuditLog"), "*.xml", false) {
			c.exchangeAuditXML(p, w)
		}
		for _, p := range c.children(filepath.Join(root, "TransportRoles", "Logs", "MessageTracking"), "MSGTRK*.LOG", false) {
			c.messageTracking(p, w, &signals)
		}
	}
	if len(roots) > 0 && r.iis != "" {
		for _, dir := range c.children(filepath.Join(r.iis, "logs", "LogFiles"), "W3SVC*", true) {
			for _, p := range c.children(dir, "*.log", false) {
				c.logRows(p, w, time.UTC, c.exchangeHTTP, nil)
			}
		}
	}
	signals.report()
}
