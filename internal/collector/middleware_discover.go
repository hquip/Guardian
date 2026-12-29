package collector

import (
	"bufio"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
	accessLogs, errorLogs, tomcatLogs []string
	ConfigFiles                       []string
	routingConfigs                    []string
	directives                        []middlewareDirective
}

type middlewareReader struct {
	middlewareDiscovery
	seen  map[string]bool
	scope SourceScope
}

func defaultMiddlewareConfigs() []middlewareConfig {
	var configs []middlewareConfig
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

func discoverMiddleware(configs []middlewareConfig, scope SourceScope) middlewareDiscovery {
	r := middlewareReader{seen: make(map[string]bool), scope: scope}
	for _, c := range configs {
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
			r.readWebConfig(c, dir, &base, "")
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
	r.errorLogs = expandLogGlobs(r.errorLogs)
	r.tomcatLogs = expandLogGlobs(r.tomcatLogs)
	return r.middlewareDiscovery
}

func (r *middlewareReader) readConfig(path string, parse func([]byte) error) {
	key := pathKey(path)
	if real, err := filepath.EvalSymlinks(path); err == nil {
		key = pathKey(real)
	}
	if r.seen[key] {
		return
	}
	if len(r.seen) >= middlewareMaxConfigs {
		r.scope.HitLimit(partMiddlewareAudit, len(r.seen), "配置文件扫描达到上限")
		return
	}
	r.seen[key] = true
	info, err := os.Stat(path)
	if err != nil {
		r.scope.RecordFileErr(path, err, "无法读取中间件配置")
		return
	}
	if !info.Mode().IsRegular() || info.Size() > middlewareConfigSize {
		r.scope.HitLimit(path, 0, "不是常规文件或配置文件过大")
		return
	}
	f, err := os.Open(path)
	if err != nil {
		r.scope.RecordFileErr(path, err, "无法打开中间件配置")
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, middlewareConfigSize+1))
	if err != nil {
		r.scope.RecordFileErr(path, err, "无法读取中间件配置")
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

func (r *middlewareReader) readWebConfig(c middlewareConfig, nginxConfDir string, base *string, mount string) {
	r.readConfig(c.path, func(data []byte) error {
		nginx := c.kind == "nginx"
		separators := "\n"
		if nginx {
			separators = ";{}"
		}
		stack := []string{mount}
		return configWords(string(data), separators, func(words []string, end byte) {
			mount := stack[len(stack)-1]
			switch end {
			case '{':
				if len(words) >= 2 && words[0] == "location" {
					p := words[len(words)-1]
					mount = "-"
					if strings.HasPrefix(p, "/") && (len(words) == 2 || words[1] == "^~" || words[1] == "=") {
						mount = p
					}
				}
				stack = append(stack, mount)
				return
			case '}':
				if len(stack) > 1 {
					stack = stack[:len(stack)-1]
				}
				return
			}
			if len(words) < 2 {
				return
			}
			name, value := strings.ToLower(words[0]), words[1]
			if !nginx && strings.HasPrefix(c.path, "/etc/apache2/") {
				value = strings.NewReplacer("${APACHE_LOG_DIR}", "/var/log/apache2", "${APACHE_RUN_DIR}", "/run/apache2").Replace(value)
			}
			switch name {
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
					r.readWebConfig(middlewareConfig{c.kind, p, *base}, nginxConfDir, base, mount)
				}
			case "root", "documentroot":
				r.root(*base, value, "")
			case "alias":
				if nginx && strings.HasPrefix(mount, "/") {
					r.root(*base, value, mount)
				} else if !nginx && len(words) >= 3 {
					r.root(*base, words[2], value)
				}
			case "access_log", "customlog":
				r.accessLogs = append(r.accessLogs, middlewareLogPath(*base, value))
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
	r.readConfig(c.path, func(data []byte) error {
		var server struct {
			XMLName  xml.Name `xml:"Server"`
			Services []struct {
				Engine struct {
					Valves []tomcatValve `xml:"Valve"`
					Hosts  []struct {
						Base     string        `xml:"appBase,attr"`
						Valves   []tomcatValve `xml:"Valve"`
						Contexts []struct {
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
		valves := func(list []tomcatValve) {
			for _, v := range list {
				if v.Class != "" {
					r.directive(c, "Valve", v.Class)
				}
				switch v.Class {
				case "org.apache.catalina.valves.AccessLogValve", "org.apache.catalina.valves.ExtendedAccessLogValve", "org.apache.catalina.valves.JsonAccessLogValve":
					logDir := middlewarePath(c.base, tomcatPath(c.base, v.Directory))
					if v.Directory == "" {
						logDir = filepath.Join(c.base, "logs")
					}
					if logDir != "" {
						prefix := v.Prefix
						if prefix == "" {
							prefix = "access_log"
						}
						r.accessLogs = append(r.accessLogs, filepath.Join(logDir, prefix+"*"+v.Suffix))
					}
				}
			}
		}
		for _, service := range server.Services {
			valves(service.Engine.Valves)
			for _, host := range service.Engine.Hosts {
				base := host.Base
				if base == "" {
					base = "webapps"
				}
				base = middlewarePath(c.base, tomcatPath(c.base, base))
				if base != "" {
					r.root(c.base, base, "")
					r.root(base, "ROOT", "")
				}
				for _, ctx := range host.Contexts {
					doc := tomcatPath(c.base, ctx.Doc)
					if base != "" || filepath.IsAbs(doc) {
						r.root(base, doc, ctx.Path)
					}
					valves(ctx.Valves)
				}
				valves(host.Valves)
			}
		}
		logDirs := []string{filepath.Join(c.base, "logs")}
		if filepath.Dir(dir) == "/etc" {
			logDirs = append(logDirs, filepath.Join("/var/log", filepath.Base(dir)))
		}
		for _, d := range logDirs {
			r.tomcatLogs = append(r.tomcatLogs, filepath.Join(d, "catalina.*"), filepath.Join(d, "localhost.*.log*"))
		}
		return nil
	})
	r.readTomcatAuditFiles(c, dir)
	r.readTomcatLogging(c, dir)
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

func (r *middlewareReader) readIIS(c middlewareConfig) {
	r.readConfig(c.path, func(data []byte) error {
		var config struct {
			XMLName xml.Name `xml:"configuration"`
			Sites   struct {
				DefaultLog iisLogFile `xml:"siteDefaults>logFile"`
				Sites      []struct {
					ID   string     `xml:"id,attr"`
					Log  iisLogFile `xml:"logFile"`
					Apps []struct {
						Path string `xml:"path,attr"`
						Dirs []struct {
							Path     string `xml:"path,attr"`
							Physical string `xml:"physicalPath,attr"`
						} `xml:"virtualDirectory"`
					} `xml:"application"`
				} `xml:"site"`
			} `xml:"system.applicationHost>sites"`
			Modules []struct {
				Image string `xml:"image,attr"`
			} `xml:"system.webServer>globalModules>add"`
			Filters []struct {
				Path string `xml:"path,attr"`
			} `xml:"system.webServer>isapiFilters>filter"`
			Locations []struct {
				Filters []struct {
					Path string `xml:"path,attr"`
				} `xml:"system.webServer>isapiFilters>filter"`
			} `xml:"location"`
		}
		if err := xml.Unmarshal(data, &config); err != nil {
			return err
		}
		for _, site := range config.Sites.Sites {
			for _, a := range site.Apps {
				for _, v := range a.Dirs {
					r.root(c.base, iisPath(v.Physical), strings.TrimSuffix(a.Path, "/")+v.Path)
				}
			}
			log := site.Log
			if log.Directory == "" {
				log.Directory = config.Sites.DefaultLog.Directory
			}
			if log.Enabled == "" {
				log.Enabled = config.Sites.DefaultLog.Enabled
			}
			if log.Directory != "" && !strings.EqualFold(log.Enabled, "false") {
				if d := middlewarePath(c.base, iisPath(log.Directory)); d != "" {
					r.accessLogs = append(r.accessLogs, filepath.Join(d, "W3SVC"+site.ID, "*.log"), filepath.Join(d, "*.log"))
				}
			}
		}
		for _, m := range config.Modules {
			r.directive(c, "globalModules", iisPath(m.Image))
		}
		for _, m := range config.Filters {
			r.directive(c, "isapiFilters", iisPath(m.Path))
		}
		for _, loc := range config.Locations {
			for _, m := range loc.Filters {
				r.directive(c, "isapiFilters", iisPath(m.Path))
			}
		}
		return nil
	})
}

func iisPath(value string) string {
	parts := strings.Split(value, "%")
	for i := 1; i+1 < len(parts); i += 2 {
		if v, ok := os.LookupEnv(parts[i]); ok && v != "" {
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
