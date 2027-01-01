package middleware

import (
	"bufio"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	middlewareMaxConfigs = 256
	middlewareConfigSize = 2 << 20
)

type middlewareConfig struct {
	kind, path, base string
}

type middlewareRoot struct {
	directory, mount string
}

type middlewareDirective struct {
	kind, name, value, path, base string
}

type middlewareDiscovery struct {
	roots                             []middlewareRoot
	AccessLogRoots                    map[string][]middlewareRoot
	accessLogHosts                    map[string]map[string][]middlewareRoot
	accessLogs, errorLogs, tomcatLogs []string
	ConfigFiles                       []string
	routingConfigs                    []string
	directives                        []middlewareDirective
}

type middlewareReader struct {
	middlewareDiscovery
	seen                 map[string]bool
	scope                model.SourceScope
	domesticDirs         map[string][]os.DirEntry
	domesticBases        map[[2]string]bool
	domesticAutoDisabled map[[3]string]bool
}

func defaultMiddlewareConfigs() []middlewareConfig {
	configs := defaultDomesticMiddlewareConfigs()
	add := func(kind string, patterns ...string) {
		for _, p := range expandLogGlobs(patterns) {
			configs = append(configs, middlewareConfig{kind: kind, path: p})
		}
	}
	if runtime.GOOS == "windows" {
		systemRoot := os.Getenv("SystemRoot")
		if systemRoot == "" {
			systemRoot = `C:\Windows`
		}
		add("iis", filepath.Join(systemRoot, "System32", "inetsrv", "config", "applicationHost.config"))
		for _, drive := range []string{"C:", "D:", "E:"} {
			add("nginx", drive+`\nginx*\conf\nginx.conf`, drive+`\openresty\nginx\conf\nginx.conf`, drive+`\phpstudy_pro\Extensions\Nginx*\conf\nginx.conf`)
			add("apache", drive+`\Apache*\conf\httpd.conf`, drive+`\xampp\apache\conf\httpd.conf`, drive+`\phpstudy_pro\Extensions\Apache*\conf\httpd.conf`)
			add("tomcat", drive+`\tomcat*\conf\server.xml`, drive+`\Program Files\Apache Software Foundation\Tomcat*\conf\server.xml`)
			add("php", drive+`\php*\php.ini`, drive+`\xampp\php\php.ini`, drive+`\phpstudy_pro\Extensions\php\*\php.ini`)
		}
	} else {
		add("nginx", "/etc/nginx/nginx.conf", "/usr/local/nginx/conf/nginx.conf", "/usr/local/openresty/nginx/conf/nginx.conf", "/www/server/nginx/conf/nginx.conf")
		add("apache", "/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf", "/usr/local/apache2/conf/httpd.conf", "/www/server/apache/conf/httpd.conf")
		add("tomcat", "/etc/tomcat*/server.xml", "/opt/*/conf/server.xml", "/usr/local/tomcat*/conf/server.xml", "/usr/share/tomcat*/conf/server.xml")
		add("php", "/etc/php.ini", "/etc/php/*/*/php.ini", "/usr/local/etc/php/php.ini", "/www/server/php/*/etc/php.ini", "/etc/php-fpm.conf", "/etc/php/*/fpm/php-fpm.conf", "/usr/local/etc/php-fpm.conf", "/www/server/php/*/etc/php-fpm.conf")
	}
	for _, key := range []string{"CATALINA_BASE", "CATALINA_HOME"} {
		if dir := os.Getenv(key); filepath.IsAbs(dir) {
			add("tomcat", filepath.Join(dir, "conf", "server.xml"))
		}
	}
	return configs
}

func discoverMiddleware(configs []middlewareConfig, scope model.SourceScope) middlewareDiscovery {
	r := middlewareReader{seen: make(map[string]bool), scope: scope}
	r.AccessLogRoots = make(map[string][]middlewareRoot)
	r.accessLogHosts = make(map[string]map[string][]middlewareRoot)
	for _, c := range configs {
		if c.kind == "tongweb" || c.kind == "bes" {
			r.discoverDomesticMiddleware(c)
			continue
		}
		c.path, _ = filepath.Abs(c.path)
		dir := filepath.Dir(c.path)
		if c.base == "" {
			c.base = dir
			switch {
			case c.kind == "tomcat" && filepath.Dir(dir) == "/etc":
				c.base = filepath.Join("/var/lib", filepath.Base(dir))
			case c.path == "/etc/nginx/nginx.conf":
				c.base = "/usr/share/nginx"
			case c.path == "/etc/httpd/conf/httpd.conf":
				c.base = "/etc/httpd"
			case (c.kind == "nginx" || c.kind == "apache" || c.kind == "tomcat") && filepath.Base(dir) == "conf":
				c.base = filepath.Dir(dir)
			}
		}
		switch c.kind {
		case "nginx", "apache":
			base := c.base
			site := new(middlewareSite)
			walk := webConfigWalk{active: make(map[string]bool), seenSites: make(map[webConfigVisit]bool), data: make(map[string][]byte)}
			r.readWebConfig(c, dir, &base, "", site, &walk)
			r.bindWebSites(site, nil, nil, nil)
		case "tomcat":
			r.readTomcat(c, dir)
		case "iis":
			r.readIIS(c)
		case "php":
			r.readPHP(c)
			if filepath.Base(c.path) == "php.ini" {
				patterns := []string{filepath.Join(dir, "conf.d", "*.ini"), filepath.Join(dir, "php.d", "*.ini")}
				if dir == "/etc" {
					patterns = append(patterns, "/etc/php.d/*.ini")
				}
				for _, p := range expandLogGlobs(patterns) {
					r.readPHP(middlewareConfig{c.kind, p, c.base})
				}
			} else if filepath.Base(c.path) == "php-fpm.conf" {
				for _, p := range expandLogGlobs([]string{filepath.Join(dir, "pool.d", "*.conf"), filepath.Join(dir, "php-fpm.d", "*.conf")}) {
					r.readPHP(middlewareConfig{c.kind, p, c.base})
				}
			}
		}
	}
	r.accessLogs = expandLogGlobs(r.accessLogs)
	expanded := make(map[string][]middlewareRoot)
	expandedHosts := make(map[string]map[string][]middlewareRoot)
	for pattern, roots := range r.AccessLogRoots {
		for _, p := range expandLogGlobs([]string{pattern}) {
			key := webLogPathKey(p)
			expanded[key] = append(expanded[key], roots...)
			for host, bound := range r.accessLogHosts[pattern] {
				if expandedHosts[key] == nil {
					expandedHosts[key] = make(map[string][]middlewareRoot)
				}
				expandedHosts[key][host] = append(expandedHosts[key][host], bound...)
			}
		}
	}
	r.AccessLogRoots = expanded
	r.accessLogHosts = expandedHosts
	r.errorLogs = expandLogGlobs(r.errorLogs)
	r.tomcatLogs = expandLogGlobs(r.tomcatLogs)
	return r.middlewareDiscovery
}

func (r *middlewareReader) readConfig(path string, parse func([]byte) error) {
	key := shared.PathKey(path)
	if real, err := filepath.EvalSymlinks(path); err == nil {
		key = shared.PathKey(real)
	}
	if r.seen[key] {
		return
	}
	if len(r.seen) >= middlewareMaxConfigs {
		r.scope.HitLimit(PartAudit, len(r.seen), "配置文件扫描达到上限")
		return
	}
	r.seen[key] = true
	info, err := os.Stat(path)
	if err != nil {
		r.recordMiddlewareFileErr(path, err, "无法读取中间件配置")
		return
	}
	if !info.Mode().IsRegular() || info.Size() > middlewareConfigSize {
		r.scope.HitLimit(path, 0, "不是常规文件或配置文件过大")
		return
	}
	f, err := os.Open(path)
	if err != nil {
		r.recordMiddlewareFileErr(path, err, "无法打开中间件配置")
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, middlewareConfigSize+1))
	if err != nil {
		r.recordMiddlewareFileErr(path, err, "无法读取中间件配置")
		return
	}
	if len(data) > middlewareConfigSize {
		r.scope.HitLimit(path, 0, "配置文件过大")
		return
	}
	before := r.routingCount()
	err = parse(data)
	r.ConfigFiles = append(r.ConfigFiles, path)
	if err != nil {
		r.scope.HitLimit(path, 0, "配置未完整解析")
		return
	}
	if r.routingCount() > before {
		r.routingConfigs = append(r.routingConfigs, path)
	}
	r.scope.Read(path, 1, "中间件配置已解析")
}

func (r *middlewareReader) recordMiddlewareFileErr(path string, err error, detail string) {
	if !r.scope.RecordFileErr(path, err, detail) {
		r.scope.Unavailable(path, detail)
	}
}

func (r *middlewareReader) routingCount() int {
	return len(r.roots) + len(r.accessLogs) + len(r.errorLogs) + len(r.tomcatLogs)
}

func (r *middlewareReader) directive(c middlewareConfig, name, value string) {
	r.directives = append(r.directives, middlewareDirective{c.kind, name, value, c.path, c.base})
}

func middlewarePath(base, value string) string {
	if value == "" || strings.ContainsAny(value, "$%\x00") || strings.Contains(value, "://") {
		return ""
	}
	if filepath.IsAbs(value) {
		return filepath.Clean(value)
	}
	return filepath.Join(base, value)
}

func middlewareLogPath(base, value string) string {
	if value == "" || strings.EqualFold(value, "off") || strings.EqualFold(value, "stderr") ||
		strings.EqualFold(value, "syslog") || strings.HasPrefix(value, "syslog:") ||
		strings.HasPrefix(value, "|") || strings.HasPrefix(value, "/dev/") {
		return ""
	}
	return middlewarePath(base, value)
}

// configWords 保留引号内的空格和 Windows 路径反斜杠。
func configWords(s string, separators string, yield func([]string, byte)) error {
	var words []string
	var word strings.Builder
	var quote byte
	active := false
	flush := func() {
		if active {
			words = append(words, word.String())
			word.Reset()
			active = false
		}
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '\\' && i+1 < len(s) && (s[i+1] == quote && quote != 0 || strings.ContainsRune("\r\n\t ;#'\"", rune(s[i+1]))):
			i++
			if s[i] == '\r' && i+1 < len(s) && s[i+1] == '\n' {
				i++
			}
			if s[i] != '\n' && s[i] != '\r' {
				active = true
				word.WriteByte(s[i])
			}
		case quote != 0:
			if ch == quote {
				quote = 0
			} else {
				word.WriteByte(ch)
			}
		case ch == '\'' || ch == '"':
			quote, active = ch, true
		case ch == '#' && (strings.Contains(separators, ";") || (!active && len(words) == 0)):
			for i+1 < len(s) && s[i+1] != '\n' {
				i++
			}
		case ch == '$' && i+1 < len(s) && s[i+1] == '{':
			if end := strings.IndexByte(s[i+2:], '}'); end >= 0 {
				word.WriteString(s[i : i+end+3])
				i += end + 2
				active = true
			}
		case strings.IndexByte(separators, ch) >= 0:
			flush()
			yield(words, ch)
			words = nil
		case ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n':
			flush()
		default:
			active = true
			word.WriteByte(ch)
		}
	}
	if quote != 0 {
		return errors.New("unterminated config quote")
	}
	flush()
	if len(words) > 0 {
		yield(words, 0)
	}
	return nil
}

type middlewareSite struct {
	hosts []string
	roots []middlewareRoot
	logs  []string
	sites []*middlewareSite
}

type webConfigVisit struct {
	path, mount string
	site        *middlewareSite
}

type webConfigWalk struct {
	active    map[string]bool
	seenSites map[webConfigVisit]bool
	data      map[string][]byte
}

func (r *middlewareReader) bindAccessLog(p string, roots []middlewareRoot, hosts []string) {
	if p != "" {
		r.AccessLogRoots[p] = append(r.AccessLogRoots[p], roots...)
		for _, h := range hosts {
			host := normalizeWebHost(h)
			if host == "" || strings.ContainsAny(host, "*?~$") {
				continue
			}
			if r.accessLogHosts[p] == nil {
				r.accessLogHosts[p] = make(map[string][]middlewareRoot)
			}
			r.accessLogHosts[p][host] = append(r.accessLogHosts[p][host], roots...)
		}
	}
}

func (r *middlewareReader) bindWebSites(site *middlewareSite, defaults []middlewareRoot, parentLogs, hosts []string) {
	if len(site.hosts) != 0 {
		hosts = site.hosts
	}
	roots := append([]middlewareRoot(nil), site.roots...)
	hasDocRoot := false
	for _, root := range roots {
		if root.mount == "" {
			hasDocRoot = true
		}
	}
	if !hasDocRoot {
		roots = append(roots, defaults...)
	}
	logs := site.logs
	if len(logs) == 0 {
		logs = parentLogs
	}
	for _, p := range logs {
		r.bindAccessLog(p, roots, hosts)
	}
	for _, child := range site.sites {
		r.bindWebSites(child, roots, logs, hosts)
	}
}

func (r *middlewareReader) readWebConfig(c middlewareConfig, nginxConfDir string, base *string, mount string, site *middlewareSite, walk *webConfigWalk) {
	key := webLogPathKey(c.path)
	visit := webConfigVisit{key, mount, site}
	if walk.active[key] || walk.seenSites[visit] {
		return
	}
	if len(walk.seenSites) >= middlewareMaxConfigs {
		r.scope.HitLimit(PartAudit, len(walk.seenSites), "配置引用扫描达到上限")
		return
	}
	walk.seenSites[visit] = true
	walk.active[key] = true
	defer delete(walk.active, key)
	parse := func(data []byte) error {
		nginx := c.kind == "nginx"
		separators := "\n"
		if nginx {
			separators = ";{}"
		}
		stack := []string{mount}
		sites := []*middlewareSite{site}
		return configWords(string(data), separators, func(words []string, end byte) {
			mount := stack[len(stack)-1]
			site := sites[len(sites)-1]
			switch end {
			case '{':
				if len(words) == 1 && words[0] == "server" {
					child := new(middlewareSite)
					site.sites = append(site.sites, child)
					site = child
				}
				if len(words) >= 2 && words[0] == "location" {
					child := new(middlewareSite)
					site.sites = append(site.sites, child)
					site = child
					p := words[len(words)-1]
					mount = "-"
					if strings.HasPrefix(p, "/") && (len(words) == 2 || words[1] == "^~" || words[1] == "=") {
						mount = p
					}
				}
				stack = append(stack, mount)
				sites = append(sites, site)
				return
			case '}':
				if len(stack) > 1 {
					stack = stack[:len(stack)-1]
					sites = sites[:len(sites)-1]
				}
				return
			}
			if len(words) == 0 {
				return
			}
			name := strings.ToLower(words[0])
			if !nginx && name == "<virtualhost" {
				child := new(middlewareSite)
				site.sites = append(site.sites, child)
				sites = append(sites, child)
				return
			}
			if !nginx && name == "</virtualhost>" && len(sites) > 1 {
				sites = sites[:len(sites)-1]
				return
			}
			if len(words) < 2 {
				return
			}
			value := words[1]
			if !nginx && strings.HasPrefix(c.path, "/etc/apache2/") {
				value = strings.NewReplacer("${APACHE_LOG_DIR}", "/var/log/apache2", "${APACHE_RUN_DIR}", "/run/apache2").Replace(value)
			}
			switch name {
			case "server_name", "servername", "serveralias":
				site.hosts = append(site.hosts, words[1:]...)
			case "serverroot":
				if !nginx {
					if dir := middlewarePath(*base, value); dir != "" {
						*base = dir
					}
				}
			case "include", "includeoptional":
				dir := *base
				if nginx {
					dir = nginxConfDir
				}
				for _, p := range configIncludes(dir, value, !nginx) {
					if name == "includeoptional" {
						if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
							continue
						}
					}
					r.readWebConfig(middlewareConfig{c.kind, p, *base}, nginxConfDir, base, mount, site, walk)
				}
			case "root", "documentroot":
				start := len(r.roots)
				if nginx && mount != "" && mount != "/" {
					if strings.HasPrefix(mount, "/") {
						if path := middlewarePath(*base, value); path != "" {
							r.root(path, strings.TrimPrefix(mount, "/"), mount)
						}
					}
				} else {
					r.root(*base, value, "")
				}
				site.roots = append(site.roots, r.roots[start:]...)
			case "alias":
				start := len(r.roots)
				if nginx && strings.HasPrefix(mount, "/") {
					r.root(*base, value, mount)
				} else if !nginx && len(words) >= 3 {
					r.root(*base, words[2], value)
				}
				site.roots = append(site.roots, r.roots[start:]...)
			case "access_log", "customlog":
				p := middlewareLogPath(*base, value)
				r.accessLogs = append(r.accessLogs, p)
				site.logs = append(site.logs, p)
			case "error_log", "errorlog":
				r.errorLogs = append(r.errorLogs, middlewareLogPath(*base, value))
			case "loadmodule", "load_module":
				if !nginx && len(words) >= 3 {
					value = words[2]
				}
				c.base = *base
				r.directive(c, name, value)
			}
		})
	}
	if data, ok := walk.data[key]; ok {
		if err := parse(data); err != nil {
			r.scope.HitLimit(c.path, 0, "配置未完整解析")
		}
		return
	}
	r.readConfig(c.path, func(data []byte) error {
		walk.data[key] = data
		return parse(data)
	})
}

func configIncludes(base, value string, allowDirectory bool) []string {
	p := middlewarePath(base, value)
	if p == "" {
		return nil
	}
	if allowDirectory {
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			p = filepath.Join(p, "*")
		}
	}
	return expandLogGlobs([]string{p})
}

func (r *middlewareReader) root(base, value, mount string) {
	if p := middlewarePath(base, value); p != "" {
		r.roots = append(r.roots, middlewareRoot{p, strings.TrimSuffix(mount, "/")})
	}
}

func (r *middlewareReader) readPHP(c middlewareConfig) {
	r.readConfig(c.path, func(data []byte) error {
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		sc.Buffer(make([]byte, 4096), middlewareConfigSize+1)
		for sc.Scan() {
			key, value, ok := strings.Cut(sc.Text(), "=")
			key = strings.ToLower(strings.TrimSpace(key))
			if !ok || key == "" || strings.HasPrefix(key, ";") || strings.HasPrefix(key, "#") {
				continue
			}
			value = phpConfigValue(value)
			switch key {
			case "include":
				for _, p := range configIncludes(filepath.Dir(c.path), value, false) {
					r.readPHP(middlewareConfig{c.kind, p, c.base})
				}
			case "error_log", "php_admin_value[error_log]", "php_value[error_log]":
				r.errorLogs = append(r.errorLogs, middlewareLogPath(c.base, value))
			case "auto_prepend_file", "auto_append_file", "php_admin_value[auto_prepend_file]", "php_admin_value[auto_append_file]",
				"php_value[auto_prepend_file]", "php_value[auto_append_file]", "extension", "zend_extension", "extension_dir":
				if value != "" && !strings.EqualFold(value, "none") {
					r.directive(c, key, value)
				}
			}
		}
		return sc.Err()
	})
}

func phpConfigValue(value string) string {
	var quote byte
	for i := 0; i < len(value); i++ {
		c := value[i]
		if quote != 0 {
			if c == quote && (i == 0 || value[i-1] != '\\') {
				quote = 0
			}
		} else if c == '\'' || c == '"' {
			quote = c
		} else if c == ';' {
			value = value[:i]
			break
		}
	}
	return strings.Trim(strings.TrimSpace(value), "'\"")
}

type tomcatValve struct {
	Class     string `xml:"className,attr"`
	Directory string `xml:"directory,attr"`
	Prefix    string `xml:"prefix,attr"`
	Suffix    string `xml:"suffix,attr"`
}

func (r *middlewareReader) readTomcat(c middlewareConfig, dir string) {
	r.readConfig(c.path, r.tomcatParser(c, dir))
	r.readTomcatAuditFiles(c, dir)
	r.readTomcatLogging(c, dir)
}

func (r *middlewareReader) tomcatParser(c middlewareConfig, dir string) func([]byte) error {
	return func(data []byte) error {
		domestic := c.kind != "tomcat"
		var server struct {
			XMLName  xml.Name `xml:"Server"`
			Services []struct {
				Engine struct {
					Valves []tomcatValve `xml:"Valve"`
					Hosts  []struct {
						Base       string        `xml:"appBase,attr"`
						AutoDeploy string        `xml:"autoDeploy,attr"`
						Name       string        `xml:"name,attr"`
						Aliases    []string      `xml:"Alias"`
						Valves     []tomcatValve `xml:"Valve"`
						Contexts   []struct {
							Path   string        `xml:"path,attr"`
							Doc    string        `xml:"docBase,attr"`
							Valves []tomcatValve `xml:"Valve"`
						} `xml:"Context"`
					} `xml:"Host"`
				} `xml:"Engine"`
			} `xml:"Service"`
		}
		if err := xml.Unmarshal(data, &server); err != nil {
			return err
		}
		valves := func(list []tomcatValve, roots []middlewareRoot, hosts []string) []string {
			var logs []string
			for _, v := range list {
				if v.Class != "" {
					r.directive(c, "Valve", v.Class)
				}
				switch v.Class {
				case "org.apache.catalina.valves.AccessLogValve", "org.apache.catalina.valves.ExtendedAccessLogValve", "org.apache.catalina.valves.JsonAccessLogValve",
					"com.tongweb.catalina.valves.AccessLogValve":
					logDir := middlewarePath(c.base, tomcatPath(c.base, v.Directory))
					if domestic {
						logDir = domesticMiddlewarePath(c.base, v.Directory)
						if v.Directory != "" && logDir == "" {
							r.scope.Unavailable(c.path+" (Valve 日志目录)", "无法静态解析日志目录")
						}
					}
					if v.Directory == "" {
						logDir = filepath.Join(c.base, "logs")
					}
					if logDir != "" {
						prefix := v.Prefix
						if prefix == "" {
							prefix = "access_log"
						}
						pattern := prefix + "*" + v.Suffix
						paths := []string{filepath.Join(logDir, pattern)}
						if domestic {
							paths = r.domesticLogFiles(logDir, pattern)
						}
						for _, p := range paths {
							r.accessLogs = append(r.accessLogs, p)
							r.bindAccessLog(p, roots, hosts)
							logs = append(logs, p)
						}
					}
				}
			}
			return logs
		}
		var hasHost, hasAutomaticHost bool
		for _, service := range server.Services {
			engineLogs := valves(service.Engine.Valves, nil, nil)
			for _, host := range service.Engine.Hosts {
				hostStart := len(r.roots)
				hosts := append([]string{host.Name}, host.Aliases...)
				base := host.Base
				if base == "" {
					base = "webapps"
				}
				base = tomcatPath(c.base, base)
				if domestic {
					hasHost = true
					hasAutomaticHost = hasAutomaticHost || !domesticDisabled(host.AutoDeploy)
					base = r.domesticWebRoot(c, base, "", true, false)
				} else if base = middlewarePath(c.base, base); base != "" {
					r.root(c.base, base, "")
					r.root(base, "ROOT", "")
					for _, p := range expandLogGlobs([]string{filepath.Join(base, "*", "WEB-INF", "web.xml")}) {
						r.readTomcatWebXML(middlewareConfig{c.kind, p, c.base}, true)
					}
					for _, p := range expandLogGlobs([]string{filepath.Join(base, "*.[wW][aA][rR]")}) {
						r.readMiddlewareWAR(c, p)
					}
				}
				for _, ctx := range host.Contexts {
					ctxStart := len(r.roots)
					doc := tomcatPath(c.base, ctx.Doc)
					if domestic {
						relativeTo := base
						if relativeTo == "" {
							relativeTo = c.base
						}
						if resolved := domesticRelativePath(c.base, relativeTo, doc); resolved != "" {
							r.domesticWebRoot(c, resolved, ctx.Path, false, false)
						} else if doc != "" {
							r.scope.Unavailable(c.path+" (应用路径)", "无法安全解析中间件应用路径")
						}
					} else if base != "" || filepath.IsAbs(doc) {
						r.root(base, doc, ctx.Path)
						if p := middlewarePath(base, doc); strings.EqualFold(filepath.Ext(p), ".war") {
							r.readMiddlewareWAR(c, p)
						} else if p != "" {
							web := filepath.Join(p, "WEB-INF", "web.xml")
							if _, err := os.Stat(web); !errors.Is(err, os.ErrNotExist) {
								r.readTomcatWebXML(middlewareConfig{c.kind, web, c.base}, true)
							}
						}
					}
					valves(ctx.Valves, r.roots[ctxStart:], hosts)
				}
				valves(host.Valves, r.roots[hostStart:], hosts)
				for _, p := range engineLogs {
					r.bindAccessLog(p, r.roots[hostStart:], hosts)
				}
			}
		}
		if domestic {
			if hasHost && !hasAutomaticHost {
				r.disableDomesticAutoDeployment(c, "autodeploy")
			}
			return nil
		}
		logDirs := []string{filepath.Join(c.base, "logs")}
		if filepath.Dir(dir) == "/etc" {
			logDirs = append(logDirs, filepath.Join("/var/log", filepath.Base(dir)))
		}
		for _, d := range logDirs {
			r.tomcatLogs = append(r.tomcatLogs, filepath.Join(d, "catalina.*"), filepath.Join(d, "localhost.*.log*"))
		}
		return nil
	}
}

func (r *middlewareReader) readTomcatLogging(c middlewareConfig, dir string) {
	p := filepath.Join(dir, "logging.properties")
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		return
	}
	r.readConfig(p, func(data []byte) error {
		values := map[string]string{}
		var handlers []string
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		sc.Buffer(make([]byte, 4096), middlewareConfigSize+1)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
				continue
			}
			key, value, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			key = strings.TrimSpace(key)
			if handler, ok := strings.CutSuffix(key, ".directory"); ok && strings.HasSuffix(handler, "FileHandler") {
				handlers = append(handlers, handler)
			}
			values[key] = strings.TrimSpace(value)
		}
		for _, h := range handlers {
			d := middlewarePath(c.base, tomcatPath(c.base, values[h+".directory"]))
			if d != "" {
				prefix, suffix := values[h+".prefix"], values[h+".suffix"]
				if prefix == "" {
					prefix = "juli."
				}
				if suffix == "" {
					suffix = ".log"
				}
				r.tomcatLogs = append(r.tomcatLogs, filepath.Join(d, prefix+"*"+suffix))
			}
		}
		return sc.Err()
	})
}

func tomcatPath(base, value string) string {
	return strings.ReplaceAll(value, "${catalina.base}", base)
}

type iisLogFile struct {
	Directory string `xml:"directory,attr"`
	Enabled   string `xml:"enabled,attr"`
}

func (l iisLogFile) withDefaults(defaults iisLogFile) iisLogFile {
	if l.Directory == "" {
		l.Directory = defaults.Directory
	}
	if l.Enabled == "" {
		l.Enabled = defaults.Enabled
	}
	return l
}

type iisWebServer struct {
	Modules []struct {
		Image string `xml:"image,attr"`
	} `xml:"globalModules>add"`
	Filters []struct {
		Path string `xml:"path,attr"`
	} `xml:"isapiFilters>filter"`
	Restrictions []struct {
		Path    string `xml:"path,attr"`
		Allowed string `xml:"allowed,attr"`
	} `xml:"security>isapiCgiRestriction>add"`
	Handlers []struct {
		Processor string `xml:"scriptProcessor,attr"`
	} `xml:"handlers>add"`
}

func (r *middlewareReader) readIIS(c middlewareConfig) {
	r.readConfig(c.path, func(data []byte) error {
		var config struct {
			XMLName xml.Name `xml:"configuration"`
			Sites   struct {
				DefaultLog   iisLogFile `xml:"siteDefaults>logFile"`
				DefaultTrace iisLogFile `xml:"siteDefaults>traceFailedRequestsLogging"`
				Sites        []struct {
					ID       string `xml:"id,attr"`
					Name     string `xml:"name,attr"`
					Bindings []struct {
						Information string `xml:"bindingInformation,attr"`
					} `xml:"bindings>binding"`
					Log   iisLogFile `xml:"logFile"`
					Trace iisLogFile `xml:"traceFailedRequestsLogging"`
					Apps  []struct {
						Path string `xml:"path,attr"`
						Dirs []struct {
							Path     string `xml:"path,attr"`
							Physical string `xml:"physicalPath,attr"`
						} `xml:"virtualDirectory"`
					} `xml:"application"`
				} `xml:"site"`
			} `xml:"system.applicationHost>sites"`
			WebServer iisWebServer `xml:"system.webServer"`
			Locations []struct {
				WebServer iisWebServer `xml:"system.webServer"`
			} `xml:"location"`
		}
		if err := xml.Unmarshal(data, &config); err != nil {
			return err
		}
		for _, site := range config.Sites.Sites {
			start := len(r.roots)
			for _, a := range site.Apps {
				for _, v := range a.Dirs {
					r.root(c.base, iisPath(v.Physical), strings.TrimSuffix(a.Path, "/")+v.Path)
				}
			}
			log := site.Log.withDefaults(config.Sites.DefaultLog)
			if log.Directory != "" && !strings.EqualFold(log.Enabled, "false") {
				if d := middlewarePath(c.base, iisPath(log.Directory)); d != "" {
					p := filepath.Join(d, "W3SVC"+site.ID, "*.log")
					r.accessLogs = append(r.accessLogs, p, filepath.Join(d, "*.log"))
					hosts := []string{site.Name, "W3SVC" + site.ID}
					for _, binding := range site.Bindings {
						if i := strings.LastIndexByte(binding.Information, ':'); i >= 0 {
							hosts = append(hosts, binding.Information[i+1:])
						}
					}
					r.bindAccessLog(p, r.roots[start:], hosts)
					r.bindAccessLog(filepath.Join(d, "*.log"), r.roots[start:], hosts)
				}
			}
			trace := site.Trace.withDefaults(config.Sites.DefaultTrace)
			if !strings.EqualFold(trace.Enabled, "false") {
				if d := middlewarePath(c.base, iisPath(trace.Directory)); d != "" {
					for _, root := range []string{filepath.Join(d, "W3SVC"+site.ID), d} {
						r.errorLogs = append(r.errorLogs, filepath.Join(root, "*.xml"), filepath.Join(root, "*.log"))
					}
				}
			}
		}
		r.readIISWebServer(c, config.WebServer)
		for _, loc := range config.Locations {
			r.readIISWebServer(c, loc.WebServer)
		}
		return nil
	})
}

func (r *middlewareReader) readIISWebServer(c middlewareConfig, web iisWebServer) {
	for _, m := range web.Modules {
		r.directive(c, "globalModules", iisPath(m.Image))
	}
	for _, f := range web.Filters {
		r.directive(c, "isapiFilters", iisPath(f.Path))
	}
	for _, rule := range web.Restrictions {
		if strings.EqualFold(rule.Allowed, "true") {
			r.directive(c, "isapiCgiRestriction", iisPath(rule.Path))
		}
	}
	for _, h := range web.Handlers {
		module, _, _ := strings.Cut(h.Processor, "|")
		r.directive(c, "handlers scriptProcessor", iisPath(strings.Trim(strings.TrimSpace(module), "\"")))
	}
}

func iisPath(value string) string {
	parts := strings.Split(value, "%")
	for i := 1; i+1 < len(parts); i += 2 {
		v := os.Getenv(parts[i])
		if v == "" {
			switch strings.ToLower(parts[i]) {
			case "systemdrive":
				v = os.Getenv("SystemDrive")
			case "systemroot", "windir":
				v = os.Getenv("SystemRoot")
				if v == "" {
					v = os.Getenv("windir")
				}
			}
		}
		if v != "" {
			parts[i] = v
			parts[i-1] += parts[i] + parts[i+1]
			parts[i], parts[i+1] = "", ""
		} else {
			parts[i-1] += "%" + parts[i] + "%" + parts[i+1]
			parts[i], parts[i+1] = "", ""
		}
	}
	return strings.Join(parts, "")
}
