package oa

import (
	"encoding/xml"
	"path/filepath"
	"regexp"
	"strings"

	"guardian/collector/shared"
)

var (
	xmlComment    = regexp.MustCompile(`(?s)<!--.*?-->`)
	handlerName   = regexp.MustCompile(`(?i)(^|[.$_/-])(cmd|shell|webshell|eval|runtime)(filter|servlet|listener|handler|module)?([.$_/-]|$)`)
	resinHandler  = regexp.MustCompile(`(?i)<(?:filter|servlet|listener)-class\b[^>]*>\s*([^<]+)`)
	nginxTokens   = regexp.MustCompile(`"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|#[^\n]*|[{};]|[^\s{};#"']+`)
	xmlCredential = regexp.MustCompile(`(?is)<(?:password|dbpassword|dbpwd|jdbcpassword|jdbc\.password|db\.password|db-password)\b[^>]*>\s*([^<]+)|<(?:property|entry|prop)\s+(?:name|key)\s*=\s*["'](?:jdbc\.|db\.)?(?:password|dbpassword|dbpwd)["'](?:\s+value\s*=\s*["']([^"']+)|\s*>\s*([^<]+))`)
)

func (c *oaCheck) auditConfig(app installation, path, data string) {
	base := strings.ToLower(filepath.Base(path))
	switch base {
	case "web.xml":
		c.auditWebXML(app, path, data)
	case "web.config":
		c.auditIISXML(app, path, data)
	case "resin.conf", "resin.xml":
		data = strings.ToLower(xmlComment.ReplaceAllString(data, ""))
		if suspiciousResin(data) {
			c.finding(app, path, "Resin 可疑处理器", "Resin 配置包含脚本执行处理器", 80)
		}
	case "weaversecurity.properties":
		if disabled(setting(data, "isOpen")) {
			c.finding(app, path, "安全保护已关闭", "WeaverSecurity.properties 中 isOpen 已关闭；核对安全补丁及配置基线", 75)
		}
	case "weaver_fix.properties", "weaver_fix_001.properties":
		if disabled(setting(data, "isFix")) {
			c.finding(app, path, "补丁配置已关闭", "补丁配置明确关闭 isFix；请核对产品版本和补丁部署", 65)
		}
	case "weaver_security_rules.xml":
		var rules struct {
			Enabled string `xml:"enabled,attr"`
			IsOpen  string `xml:"isOpen,attr"`
			Open    string `xml:"isOpen"`
		}
		if xml.Unmarshal([]byte(data), &rules) != nil {
			c.src.Unavailable(path, "安全规则 XML 无法解析")
		} else if disabled(rules.Enabled) || disabled(rules.IsOpen) || disabled(rules.Open) {
			c.finding(app, path, "安全规则已关闭", "安全规则文件显式关闭了保护；核对安全补丁及配置基线", 75)
		}
	case "weaver.properties", "datasourcectp.properties", "prop.xml":
		if hasPlainCredential(base, data) {
			c.finding(app, path, "数据库凭据配置风险", "配置包含疑似明文或弱数据库口令；未采集口令值", 45)
		}
	case "php.ini":
		for _, key := range words("auto_prepend_file auto_append_file") {
			if v := setting(data, key); v != "" && !disabled(v) && !strings.EqualFold(v, "none") {
				c.finding(app, path, "PHP 自动加载脚本", "PHP 配置启用 "+key+"；请核对加载文件与部署基线", 70)
			}
		}
		if v := strings.ToLower(setting(data, "allow_url_include")); v == "on" || v == "yes" || v == "true" || v == "1" {
			c.finding(app, path, "PHP 远程包含已开启", "PHP 配置启用 allow_url_include", 50)
		}
	case "nginx.conf":
		if attachmentPHP(data) {
			c.finding(app, path, "附件目录可执行 PHP", "Nginx 附件目录 location 配置了 PHP/FastCGI 处理", 75)
		}
	case "oa_config.php":
		if suspiciousScript(strings.ToLower(data)) {
			c.finding(app, path, "OA 配置疑似篡改", "OA 配置包含命令执行特征", 85)
		}
	}
}

func suspiciousResin(data string) bool {
	if strings.Contains(data, "bsh.servlet.bshservlet") || suspiciousScript(data) {
		return true
	}
	for _, m := range resinHandler.FindAllStringSubmatch(data, -1) {
		if handlerName.MatchString(strings.TrimSpace(m[1])) {
			return true
		}
	}
	return false
}

type javaHandler struct {
	Name  string `xml:"servlet-name"`
	Class string `xml:"servlet-class"`
}

func (c *oaCheck) auditWebXML(app installation, path, data string) {
	var web struct {
		Servlets  []javaHandler `xml:"servlet"`
		Listeners []string      `xml:"listener>listener-class"`
		Filters   []string      `xml:"filter>filter-class"`
		Mappings  []struct {
			Name string   `xml:"servlet-name"`
			URLs []string `xml:"url-pattern"`
		} `xml:"servlet-mapping"`
		Constraints []struct {
			Resources []struct {
				URLs      []string `xml:"url-pattern"`
				Methods   []string `xml:"http-method"`
				Omissions []string `xml:"http-method-omission"`
			} `xml:"web-resource-collection"`
			Auth *struct{} `xml:"auth-constraint"`
		} `xml:"security-constraint"`
	}
	if xml.Unmarshal([]byte(data), &web) != nil {
		c.src.Unavailable(path, "无法解析 Web 应用 XML")
		return
	}
	protected := func(route string) bool {
		authenticated := false
		for _, constraint := range web.Constraints {
			for _, resource := range constraint.Resources {
				for _, raw := range resource.URLs {
					p := strings.ToLower(strings.TrimSpace(raw))
					if p == route && constraint.Auth == nil {
						return false
					}
					if constraint.Auth == nil || len(resource.Methods) > 0 || len(resource.Omissions) > 0 {
						continue
					}
					if p == route || p == "/" || p == "/*" ||
						(strings.HasPrefix(p, "*.") && strings.HasSuffix(route, p[1:])) ||
						(strings.HasSuffix(p, "/*") && (route == p[:len(p)-2] || strings.HasPrefix(route, p[:len(p)-1]))) {
						authenticated = true
					}
				}
			}
		}
		return authenticated
	}
	classes := append(web.Filters, web.Listeners...)
	for _, servlet := range web.Servlets {
		classes = append(classes, servlet.Class)
	}
	for _, class := range classes {
		class = strings.TrimSpace(class)
		if strings.EqualFold(class, "bsh.servlet.BshServlet") {
			c.finding(app, path, "BeanShell Servlet 已注册", "Web 应用注册 BeanShell 脚本执行 Servlet；请核对厂商安全补丁", 85)
			break
		}
		if handlerName.MatchString(class) || suspiciousScript(strings.ToLower(class)) {
			c.finding(app, path, "可疑 Web 组件", "Servlet、Filter 或 Listener 的实现类含可疑执行特征", 75)
			break
		}
	}
	for _, m := range web.Mappings {
		for _, raw := range m.URLs {
			route := strings.ToLower(strings.TrimSpace(raw))
			if app.product.name == "致远" && !protected(route) {
				switch route {
				case "/htmlofficeservlet", "/thirdpartycontroller.do", "/ajax.do":
					c.finding(app, path, "敏感路由缺少容器认证约束", "web.xml 未声明该路由的容器认证约束；应用层控制需另行核对", 35)
					return
				}
			}
		}
	}
	if app.product.name == "用友" {
		for _, servlet := range web.Servlets {
			if strings.HasSuffix(strings.ToLower(strings.TrimSpace(servlet.Class)), ".monitorservlet") {
				c.finding(app, path, "监控 Servlet 已注册", "注册了 MonitorServlet；核对补丁与访问控制", 40)
				break
			}
		}
	}
}

func (c *oaCheck) auditIISXML(app installation, path, data string) {
	type handler struct {
		Name string `xml:"name,attr"`
		Type string `xml:"type,attr"`
	}
	var web struct {
		Errors struct {
			Mode string `xml:"mode,attr"`
		} `xml:"system.web>customErrors"`
		Modules        []handler `xml:"system.webServer>modules>add"`
		Handlers       []handler `xml:"system.webServer>handlers>add"`
		LegacyModules  []handler `xml:"system.web>httpModules>add"`
		LegacyHandlers []handler `xml:"system.web>httpHandlers>add"`
	}
	if xml.Unmarshal([]byte(data), &web) != nil {
		c.src.Unavailable(path, "无法解析 IIS Web.config")
		return
	}
	if strings.EqualFold(web.Errors.Mode, "off") {
		c.finding(app, path, "IIS 应用详细错误开启", "Web.config 中 customErrors 为 Off", 30)
	}
	for _, group := range [][]handler{web.Modules, web.Handlers, web.LegacyModules, web.LegacyHandlers} {
		for _, entry := range group {
			if handlerName.MatchString(entry.Name) || handlerName.MatchString(entry.Type) || suspiciousScript(strings.ToLower(entry.Type)) {
				c.finding(app, path, "可疑 IIS 组件", "Web.config 注册了含可疑执行特征的模块或处理器", 75)
				return
			}
		}
	}
}

func disabled(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "off", "false", "no", "0":
		return true
	}
	return false
}

func setting(data, key string) string {
	value := ""
	for _, line := range strings.Split(strings.TrimPrefix(data, "\ufeff"), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), key) {
			value = configValue(v)
		}
	}
	return value
}

func configValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 1 && (v[0] == '"' || v[0] == '\'') {
		if end := strings.IndexByte(v[1:], v[0]); end >= 0 {
			return strings.TrimSpace(v[1 : end+1])
		}
	}
	if end := strings.IndexAny(v, "#;"); end >= 0 {
		v = v[:end]
	}
	return strings.TrimSpace(v)
}

func hasPlainCredential(base, data string) bool {
	plain := func(raw string) bool {
		value := strings.TrimSpace(raw)
		low := strings.ToLower(value)
		switch low {
		case "123456", "password", "password123", "admin", "root", "sa":
			return true
		}
		_, encoded := shared.MatchAny(low, words("enc( {aes} {des} {rsa} {sha} {bcrypt} {cipher}"))
		return !encoded && !shared.IsPlaceholderSecret(value)
	}
	if base == "prop.xml" {
		for _, match := range xmlCredential.FindAllStringSubmatch(xmlComment.ReplaceAllString(data, ""), -1) {
			for _, field := range match[1:] {
				if plain(field) {
					return true
				}
			}
		}
		return false
	}
	for _, key := range words("password pwd dbpassword dbpwd db.password jdbc.password jdbcPassword db_password db-pwd") {
		if plain(setting(data, key)) {
			return true
		}
	}
	return false
}

func attachmentPHP(data string) bool {
	type block struct {
		inAttach, plainAttach, phpRegex, attachPHPGuard bool
		fastCGI, denied, attachmentPrefix, siblingPHP   bool
		guarded, allowed                                bool
	}
	var args []string
	stack := []block{{}}
	for _, t := range nginxTokens.FindAllString(data, -1) {
		switch {
		case strings.HasPrefix(t, "#"):
		case t == "{":
			b := block{inAttach: stack[len(stack)-1].inAttach}
			if len(args) > 1 && args[0] == "location" {
				p := strings.ToLower(strings.Trim(args[len(args)-1], `"'`))
				attachment := p == "/attach" || strings.HasPrefix(p, "/attach/")
				regex := len(args) == 3 && (args[1] == "~" || args[1] == "~*")
				b.inAttach = b.inAttach || attachment || strings.HasPrefix(p, "^/attach/")
				b.plainAttach = len(args) == 2 && (p == "/attach" || p == "/attach/")
				b.phpRegex = regex && strings.HasPrefix(p, `\.php`)
				b.attachPHPGuard = regex && p == `^/attach/.*\.php$`
			}
			stack = append(stack, b)
			args = args[:0]
		case t == "}":
			if len(stack) > 1 {
				b := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				if (b.inAttach && b.fastCGI && !b.denied) || (b.attachmentPrefix && b.siblingPHP) {
					return true
				}
				parent := &stack[len(stack)-1]
				parent.attachmentPrefix = parent.attachmentPrefix || b.plainAttach
				parent.siblingPHP = parent.siblingPHP || (b.phpRegex && b.fastCGI && !b.denied && !parent.guarded)
				parent.guarded = parent.guarded || (b.attachPHPGuard && b.denied)
			}
			args = args[:0]
		case t == ";":
			if len(args) > 1 {
				b := &stack[len(stack)-1]
				b.fastCGI = b.fastCGI || args[0] == "fastcgi_pass"
				b.denied = b.denied || (args[0] == "deny" && args[1] == "all" && !b.allowed) || args[0] == "return"
				b.allowed = b.allowed || args[0] == "allow"
			}
			args = args[:0]
		default:
			args = append(args, t)
		}
	}
	return stack[0].attachmentPrefix && stack[0].siblingPHP
}
