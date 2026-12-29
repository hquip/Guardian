package collector

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const partMiddlewareAudit = "中间件配置与模块审计"

// CollectMiddlewareAudit 检查中间件加载项及高风险配置。
func CollectMiddlewareAudit() []PersistenceItem {
	scope := SourceFor(DimPersistence, partMiddlewareAudit)
	d := discoverMiddleware(defaultMiddlewareConfigs(), scope)
	return auditMiddleware(d)
}

func (r *middlewareReader) readTomcatAuditFiles(c middlewareConfig, dir string) {
	users := middlewareConfig{c.kind, filepath.Join(dir, "tomcat-users.xml"), c.base}
	r.readConfig(users.path, func(data []byte) error {
		var config struct {
			XMLName xml.Name `xml:"tomcat-users"`
			Users   []struct {
				Name     string `xml:"username,attr"`
				Legacy   string `xml:"name,attr"`
				Password string `xml:"password,attr"`
				Roles    string `xml:"roles,attr"`
			} `xml:"user"`
		}
		if err := xml.Unmarshal(data, &config); err != nil {
			return err
		}
		for _, u := range config.Users {
			name := u.Name
			if name == "" {
				name = u.Legacy
			}
			for _, role := range strings.Split(u.Roles, ",") {
				switch strings.TrimSpace(role) {
				case "manager-gui", "manager-script", "admin-gui", "admin-script":
					switch {
					case weakTomcatPassword(name, u.Password):
						r.directive(users, "弱口令管理账号", name)
					case !encodedTomcatPassword(u.Password) && !(strings.HasPrefix(u.Password, "${") && strings.HasSuffix(u.Password, "}")):
						r.directive(users, "疑似明文口令管理账号", name)
					}
					goto nextUser
				}
			}
		nextUser:
		}
		return nil
	})

	web := middlewareConfig{c.kind, filepath.Join(dir, "web.xml"), c.base}
	r.readConfig(web.path, func(data []byte) error {
		var config struct {
			XMLName   xml.Name `xml:"web-app"`
			Filters   []string `xml:"filter>filter-class"`
			Servlets  []string `xml:"servlet>servlet-class"`
			Listeners []string `xml:"listener>listener-class"`
		}
		if err := xml.Unmarshal(data, &config); err != nil {
			return err
		}
		for i, kinds := range [][]string{config.Filters, config.Servlets, config.Listeners} {
			for _, v := range kinds {
				if v = strings.TrimSpace(v); v != "" {
					r.directive(web, []string{"filter-class", "servlet-class", "listener-class"}[i], v)
				}
			}
		}
		return nil
	})
}

func weakTomcatPassword(name, password string) bool {
	p := strings.ToLower(strings.TrimSpace(password))
	if p == strings.ToLower(name) {
		return true
	}
	switch p {
	case "", "admin", "admin123", "administrator", "tomcat", "tomcat123", "manager", "changeme", "password", "password123", "123456", "12345678", "root", "s3cret", "secret":
		return true
	}
	return false
}

func encodedTomcatPassword(password string) bool {
	// Tomcat 支持十六进制摘要、LDAP 摘要前缀及 salt$iterations$digest。
	for _, prefix := range []string{"{MD5}", "{SHA}", "{SSHA}", "{SSHA256}"} {
		if strings.HasPrefix(password, prefix) && len(password) > len(prefix) {
			return true
		}
	}
	parts := strings.Split(password, "$")
	if len(parts) == 3 && hexString(parts[0]) && hexString(parts[2]) && parts[1] != "" &&
		strings.Trim(parts[1], "0123456789") == "" {
		return true
	}
	switch len(password) {
	case 32, 40, 64, 96, 128:
		return hexString(password)
	}
	return false
}

func hexString(s string) bool {
	return s != "" && strings.Trim(s, "0123456789abcdefABCDEF") == ""
}

func auditMiddleware(d middlewareDiscovery) []PersistenceItem {
	phpExtDirs := map[string]string{}
	for _, x := range d.directives {
		if x.kind == "php" && x.name == "extension_dir" {
			phpExtDirs[x.base] = x.value
		}
	}
	var out []PersistenceItem
	seen := map[[3]string]bool{}
	for _, x := range d.directives {
		score, reason := 0, ""
		value := x.value
		switch x.kind {
		case "nginx", "apache", "iis":
			if value == "" {
				continue
			}
			resolved := middlewarePath(x.base, value)
			if !standardMiddlewareModule(x.kind, resolved) {
				score, reason = 65, "模块路径不在标准安装目录或指向用户/临时目录"
				if resolved == "" {
					value = "（路径无法静态解析）"
				}
			}
		case "php":
			switch x.name {
			case "extension_dir":
				continue
			case "extension", "zend_extension":
				if !strings.ContainsAny(value, "/\\:$%") {
					dir, configured := phpExtDirs[x.base]
					if !configured {
						continue
					}
					value = filepath.Join(dir, value)
				}
				resolved := middlewarePath(x.base, value)
				if !standardMiddlewareModule("php", resolved) {
					score, reason = 65, "PHP 扩展路径不在标准目录或指向用户/临时目录"
					if resolved == "" {
						value = "（路径无法静态解析）"
					}
				}
			default:
				score, reason = 70, "PHP 配置为每个请求自动加载文件"
				if middlewarePath(x.base, value) == "" {
					value = "（路径无法静态解析）"
				}
			}
		case "tomcat":
			switch x.name {
			case "弱口令管理账号", "疑似明文口令管理账号":
				score, reason = 65, "Tomcat 高权限管理账号配置了"+strings.TrimSuffix(x.name, "管理账号")
			case "Valve":
				if !standardTomcatClass(value, false) {
					score, reason = 65, "非标准 Tomcat Valve，需核实来源"
				}
			default:
				if !standardTomcatClass(value, true) {
					score, reason = 55, "全局 web.xml 注册非标准 Web 组件，需核实来源"
				}
			}
		}
		key := [3]string{x.path, x.name, x.value}
		if score == 0 || seen[key] {
			continue
		}
		seen[key] = true
		item := PersistenceItem{Category: partMiddlewareAudit, Name: x.kind + " " + x.name, Command: value, Location: x.path}
		if x.kind == "tomcat" && strings.HasSuffix(x.name, "管理账号") {
			item.Command, item.User = "", value
		}
		var risk riskAccumulator
		risk.add(score, reason)
		item.RiskLevel, item.RiskScore, item.RiskReasons = risk.result()
		out = append(out, item)
	}
	return out
}

func standardTomcatClass(class string, web bool) bool {
	return strings.HasPrefix(class, "org.apache.catalina.") || strings.HasPrefix(class, "org.apache.tomcat.") ||
		(web && (strings.HasPrefix(class, "org.apache.jasper.") || strings.HasPrefix(class, "jakarta.") || strings.HasPrefix(class, "javax.")))
}

func standardMiddlewareModule(kind, path string) bool {
	if path == "" {
		return false
	}
	path = filepath.Clean(path)
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		real = path
	}
	if runtime.GOOS == "windows" {
		volume := filepath.VolumeName(path)
		systemRoot := os.Getenv("SystemRoot")
		if systemRoot == "" {
			systemRoot = `C:\Windows`
		}
		var roots []string
		switch kind {
		case "iis":
			roots = []string{filepath.Join(systemRoot, "System32", "inetsrv"), filepath.Join(systemRoot, "SysWOW64", "inetsrv"),
				volume + `\Program Files`, volume + `\Program Files (x86)`}
		case "nginx":
			roots = []string{volume + `\nginx\modules`, volume + `\openresty\nginx\modules`}
		case "apache":
			roots = []string{volume + `\Apache24\modules`, volume + `\xampp\apache\modules`}
		case "php":
			roots = []string{volume + `\php\ext`, volume + `\xampp\php\ext`}
		}
		if volume == "" || strings.HasPrefix(volume, `\\`) {
			return false
		}
		return withinMiddlewareDirs(path, roots) && withinMiddlewareDirs(real, roots)
	}
	var roots []string
	switch kind {
	case "nginx":
		roots = []string{"/usr/lib/nginx/modules", "/usr/lib64/nginx/modules", "/usr/share/nginx/modules", "/usr/local/nginx/modules",
			"/usr/local/openresty/nginx/modules", "/etc/nginx/modules", "/www/server/nginx/modules"}
	case "apache":
		roots = []string{"/usr/lib/apache2/modules", "/usr/lib64/httpd/modules", "/usr/lib/httpd/modules", "/etc/httpd/modules",
			"/usr/local/apache2/modules", "/www/server/apache/modules"}
	case "php":
		roots = []string{"/usr/lib/php", "/usr/lib64/php", "/usr/lib/php8/modules", "/usr/local/lib/php/extensions", "/usr/lib64/php-zts/modules", "/www/server/php"}
	}
	return withinMiddlewareDirs(path, roots) && withinMiddlewareDirs(real, roots)
}

func withinMiddlewareDirs(path string, roots []string) bool {
	for _, root := range roots {
		rel, err := filepath.Rel(pathKey(root), pathKey(path))
		if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}
