package dataai

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

func settings(b []byte, separators string) map[string]string {
	out := make(map[string]string)
	for line := range strings.SplitSeq(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") || strings.HasPrefix(line, ";") {
			continue
		}
		if i := strings.IndexAny(line, separators); i >= 0 {
			out[strings.ToLower(strings.TrimSpace(line[:i]))] = setting(line[i+1:])
		}
	}
	return out
}

func setting(s string) string {
	s = strings.TrimSpace(s)
	for i, r := range s {
		if r == '#' && i > 0 && (s[i-1] == ' ' || s[i-1] == '\t') {
			s = strings.TrimSpace(s[:i])
			break
		}
	}
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		s = s[1 : len(s)-1]
	}
	return s
}

func is(s, value string) bool { return strings.EqualFold(strings.TrimSpace(s), value) }

func (c *check) xml(path string, b []byte, visit func(xml.StartElement)) bool {
	d := xml.NewDecoder(bytes.NewReader(b))
	seen := false
	for {
		token, err := d.Token()
		if errors.Is(err, io.EOF) && seen {
			return true
		}
		if err != nil {
			c.src.Unavailable(path, "无法解析 XML 配置")
			return false
		}
		if el, ok := token.(xml.StartElement); ok {
			seen = true
			visit(el)
		}
	}
}

func attribute(el xml.StartElement, name string) string {
	for _, attr := range el.Attr {
		if attr.Name.Local == name {
			return attr.Value
		}
	}
	return ""
}

var activeSignals = []signal{
	sig(`\b(?:ClassPathXmlApplicationContext|FileSystemXmlApplicationContext|org\.springframework\.context\.support)\b`, "CVE-2023-46604 相关日志", high),
	sig(`\b(?:PUT|MOVE)\s+/fileserver/`, "CVE-2016-3088 相关日志", high),
}
var activeAuth = regexp.MustCompile(`(?i)\bSecurityException\b|user name or password is invalid`)
var jspPayload = regexp.MustCompile(`(?i)Runtime\s*\.\s*getRuntime\s*\(|(?:new\s+)?ProcessBuilder\s*\(|defineClass\s*\(|/dev/tcp/`)

func activeMQ(c *check, s service) {
	c.configs(s, func(path string, b []byte) {
		switch filepath.Base(path) {
		case "jetty-realm.properties", "users.properties", "artemis-users.properties":
			for user, value := range settings(b, "=:") {
				password, _, _ := strings.Cut(value, ",")
				if (user == "admin" || user == "user" || user == "guest") && is(password, user) {
					c.finding(path, "默认账号凭据", "服务配置仍包含默认账号及其弱密码", high)
					break
				}
			}
		case "activemq.xml", "broker.xml", "jetty.xml":
			c.activeXML(path, b)
		}
	})
	c.logs(s.logs, activeSignals, activeAuth)
	for _, root := range c.paths(s.extras) {
		c.activeWebapps(root)
	}
}

func (c *check) activeXML(path string, b []byte) {
	broker, auth, anonymous, jettyDisabled, bind := false, false, false, false, false
	if !c.xml(path, b, func(e xml.StartElement) {
		switch e.Name.Local {
		case "broker":
			broker = true
		case "simpleAuthenticationPlugin", "jaasAuthenticationPlugin", "jaasCertificateAuthenticationPlugin", "jaasDualAuthenticationPlugin":
			auth = true
		case "property":
			name, value := attribute(e, "name"), attribute(e, "value")
			jettyDisabled = jettyDisabled || name == "authenticate" && is(value, "false")
			auth = auth || name == "authenticate" && is(value, "true") || name == "securityHandler" || name == "constraintMappings"
			bind = bind || name == "host" && is(value, "0.0.0.0")
		}
		for _, attr := range e.Attr {
			anonymous = anonymous || (is(attr.Name.Local, "allowAnonymous") || is(attr.Name.Local, "anonymousAccessAllowed")) && is(attr.Value, "true")
		}
	}) {
		return
	}
	switch filepath.Base(path) {
	case "activemq.xml":
		if anonymous || broker && !auth {
			c.finding(path, "Broker 未要求认证", "ActiveMQ Classic 未配置认证插件或允许匿名连接", high)
		}
	case "broker.xml":
		var props struct {
			Enabled string `xml:"core>security-enabled"`
		}
		if xml.Unmarshal(b, &props) == nil && is(props.Enabled, "false") {
			c.finding(path, "Broker 未要求认证", "Artemis security-enabled 已关闭", high)
		}
	case "jetty.xml":
		if jettyDisabled || bind && !auth {
			c.finding(path, "Web 控制台未要求认证", "Jetty 关闭认证或在通配地址监听且未设置认证", high)
		}
	}
}

func (c *check) activeWebapps(root string) {
	entries, matches := 0, 0
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			c.fileError(path, err)
			return nil
		}
		entries++
		if entries > 4096 || matches >= pathLimit {
			c.src.HitLimit(root, entries-1, "达到 Web 应用文件检查上限")
			return filepath.SkipAll
		}
		ext := strings.ToLower(filepath.Ext(path))
		if d.IsDir() || ext != ".jsp" && ext != ".jspx" {
			return nil
		}
		matches++
		if b, _, ok := c.read(path, configLimit, false); ok && jspPayload.Match(b) {
			c.finding(path, "疑似 JSP WebShell", "JSP 包含进程执行或动态类加载迹象", high)
		}
		return nil
	})
	if err != nil {
		c.fileError(root, err)
	}
}
