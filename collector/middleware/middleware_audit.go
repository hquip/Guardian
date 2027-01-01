package middleware

import (
	"archive/zip"
	"cmp"
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"guardian/collector/database"
	"guardian/collector/shared"
	"guardian/model"
)

const PartAudit = "中间件配置与模块审计"

// CollectMiddlewareAudit 检查中间件加载项及高风险配置。
func CollectMiddlewareAudit() []model.PersistenceItem {
	scope := shared.SourceFor(model.DimPersistence, PartAudit)
	d := discoverMiddleware(defaultMiddlewareConfigs(), scope)
	return append(auditMiddlewareWithIntegrity(d, scope, shared.NewPackageVerifier()),
		auditJavaMiddleware(discoverJavaMiddleware(scope), scope, time.Now())...)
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

	r.readTomcatWebXML(middlewareConfig{c.kind, filepath.Join(dir, "web.xml"), c.base}, false)
}

func (r *middlewareReader) readTomcatWebXML(web middlewareConfig, app bool) {
	r.readConfig(web.path, func(data []byte) error { return r.parseWebXML(web, data, app) })
}

func (r *middlewareReader) readMiddlewareWAR(c middlewareConfig, path string) {
	web := middlewareConfig{c.kind, path + "!/WEB-INF/web.xml", c.base}
	if !r.claimWARDescriptor(webLogPathKey(path) + "!/WEB-INF/web.xml") {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		r.recordMiddlewareFileErr(web.path, err, "无法读取中间件 WAR")
		return
	}
	if !info.Mode().IsRegular() || c.kind != "tomcat" && info.Size() > 128<<20 {
		r.scope.HitLimit(web.path, 0, "WAR 不是常规文件或超过检查上限")
		return
	}
	if (c.kind == "tongweb" || c.kind == "bes") && info.Size() > webshellMaxArchive {
		r.scope.HitLimit(web.path, 0, "WAR 超过归档读取上限")
		return
	}
	war, err := zip.OpenReader(path)
	if err != nil {
		if err == zip.ErrFormat {
			r.scope.HitLimit(web.path, 0, "WAR 格式无效")
		} else {
			r.recordMiddlewareFileErr(web.path, err, "无法打开中间件 WAR")
		}
		return
	}
	defer war.Close()
	r.readWARDescriptor(web, war.File)
}

func (r *middlewareReader) claimWARDescriptor(key string) bool {
	if r.seen[key] {
		return false
	}
	if len(r.seen) >= middlewareMaxConfigs {
		r.scope.HitLimit(PartAudit, len(r.seen), "配置文件扫描达到上限")
		return false
	}
	r.seen[key] = true
	return true
}

func (r *middlewareReader) readWARDescriptor(web middlewareConfig, files []*zip.File) {
	for _, entry := range files {
		if entry.Name != "WEB-INF/web.xml" {
			continue
		}
		if !entry.Mode().IsRegular() || entry.UncompressedSize64 > middlewareConfigSize {
			r.scope.HitLimit(web.path, 0, "WAR 内的配置不是常规文件或过大")
			return
		}
		rc, err := entry.Open()
		if err != nil {
			r.scope.HitLimit(web.path, 0, "无法打开 WAR 内的配置")
			return
		}
		data, err := io.ReadAll(io.LimitReader(rc, middlewareConfigSize+1))
		rc.Close()
		if err != nil || len(data) > middlewareConfigSize || r.parseWebXML(web, data, true) != nil {
			r.scope.HitLimit(web.path, 0, "WAR 内的配置未完整读取或解析")
			return
		}
		r.scope.Read(web.path, 1, "WAR 内的中间件配置已解析")
		return
	}
	r.scope.NotFound(web.path, "WAR 不含应用部署描述符")
}

func (r *middlewareReader) parseWebXML(web middlewareConfig, data []byte, app bool) error {
	var config struct {
		XMLName xml.Name `xml:"web-app"`
		Filters []struct {
			Name  string `xml:"filter-name"`
			Class string `xml:"filter-class"`
		} `xml:"filter"`
		Mappings []struct {
			Name     string   `xml:"filter-name"`
			Patterns []string `xml:"url-pattern"`
		} `xml:"filter-mapping"`
		Servlets []struct {
			Name  string `xml:"servlet-name"`
			Class string `xml:"servlet-class"`
		} `xml:"servlet"`
		Listeners []string `xml:"listener>listener-class"`
	}
	if err := xml.Unmarshal(data, &config); err != nil {
		return err
	}
	wildcard := map[string]bool{}
	for _, m := range config.Mappings {
		for _, p := range m.Patterns {
			if strings.TrimSpace(p) == "/*" {
				wildcard[strings.TrimSpace(m.Name)] = true
			}
		}
	}
	add := func(name, class string, extra bool) {
		class = strings.TrimSpace(class)
		if class != "" && (!app || extra || suspiciousMiddlewareName(class)) {
			if app {
				name = "WEB-INF " + name
			}
			r.directive(web, name, class)
		}
	}
	for _, f := range config.Filters {
		add("filter-class", f.Class, wildcard[strings.TrimSpace(f.Name)] && !strings.Contains(strings.TrimSpace(f.Class), "."))
	}
	for _, s := range config.Servlets {
		class := strings.TrimSpace(s.Class)
		add("servlet-class", class, class != "org.apache.jasper.servlet.JspServlet" &&
			(strings.EqualFold(strings.TrimSpace(s.Name), "jsp") || strings.HasSuffix(class, ".JspServlet")))
	}
	for _, l := range config.Listeners {
		add("listener-class", l, false)
	}
	return nil
}

func suspiciousMiddlewareName(name string) bool {
	low := strings.ToLower(name)
	for _, indicator := range []string{"behinder", "godzilla", "suo5", "regeorg", "neoreg", "webshell", "memshell",
		"cmdshell", "shellfilter", "shellservlet", "shelllistener", "cmdfilter", "cmdservlet", "execfilter", "execservlet",
		"processbuilder", "scriptengine"} {
		if strings.Contains(low, indicator) {
			return true
		}
	}
	return false
}

func phpExtensionPaths(x middlewareDirective, dir string, patterns []string) []string {
	if strings.ContainsAny(x.value, "/\\:$%") {
		return []string{middlewarePath(x.base, x.value)}
	}
	name := x.value
	if ext := strings.ToLower(filepath.Ext(name)); ext != ".so" && ext != ".dll" {
		if runtime.GOOS == "windows" {
			name += ".dll"
			if !strings.HasPrefix(strings.ToLower(name), "php_") {
				name = "php_" + name
			}
		} else {
			name += ".so"
		}
	}
	if dir != "" {
		base := middlewarePath(x.base, dir)
		if base != "" {
			if fi, err := os.Stat(filepath.Join(base, x.value)); err == nil && fi.Mode().IsRegular() {
				return []string{filepath.Join(base, x.value)}
			}
			return []string{filepath.Join(base, name)}
		}
		return nil
	}
	if runtime.GOOS == "windows" {
		patterns = []string{filepath.Join(x.base, "ext")}
	}
	abi := phpConfigABI(x.path)
	var matches, preferred []string
	for _, pattern := range patterns {
		for _, candidate := range expandLogGlobs([]string{filepath.Join(pattern, name)}) {
			if fi, err := os.Stat(candidate); err == nil && fi.Mode().IsRegular() {
				matches = append(matches, candidate)
				if abi != "" && filepath.Base(filepath.Dir(candidate)) == abi {
					preferred = append(preferred, candidate)
				}
			}
		}
	}
	if len(preferred) != 0 {
		return shared.DedupPaths(preferred)
	}
	return shared.DedupPaths(matches)
}

func phpConfigABI(path string) string {
	_, versionPath, found := strings.Cut(filepath.ToSlash(path), "/etc/php/")
	if !found {
		return ""
	}
	version, _, _ := strings.Cut(versionPath, "/")
	return map[string]string{
		"7.0": "20151012", "7.1": "20160303", "7.2": "20170718", "7.3": "20180731", "7.4": "20190902",
		"8.0": "20200930", "8.1": "20210902", "8.2": "20220829", "8.3": "20230831", "8.4": "20240924", "8.5": "20250925",
	}[version]
}

func scorePHPExtension(x middlewareDirective, dir, resolved string, src model.SourceScope, verify shared.PkgFileVerifier) (int, string) {
	status := shared.PkgUnknown
	var detail, format string
	if filepath.IsAbs(resolved) && !database.NonlocalPath(resolved) {
		status = verify(resolved, src)
		if data, ok := database.ReadIntegrityLibrary(resolved, src); ok {
			format, detail = database.DescribeIntegrityLibrary(data)
		}
	} else {
		src.NoPermission("PHP 扩展: "+x.path+": "+x.value, "无法在本机解析扩展文件")
	}
	score, reason := 0, ""
	switch {
	case status == shared.PkgModified:
		score, reason = 75, "PHP 扩展与软件包校验和不符，疑似被篡改"
	case status == shared.PkgUnowned:
		score, reason = 65, "PHP 扩展未归属任何系统软件包，需核验来源"
	case suspiciousMiddlewareName(filepath.Base(x.value)):
		score, reason = 65, "PHP 扩展名称命中已知后门特征"
	case detail != "" && format == "":
		score, reason = 65, "PHP 扩展缺少有效的 ELF/PE 标识"
	case status != shared.PkgVerified && resolved != "" && !standardMiddlewareModule("php", resolved):
		score, reason = 65, "PHP 扩展路径不在标准目录或指向用户/临时目录"
		if fi, err := os.Stat(resolved); err == nil && fi.Mode().IsRegular() &&
			fi.ModTime().After(time.Now().AddDate(0, 0, -30)) {
			reason += "，文件近 30 天有修改"
		}
	case resolved == "" && (dir != "" || strings.ContainsAny(x.value, "/\\:$%")):
		score, reason = 65, "PHP 扩展路径无法静态解析，需核实来源"
	}
	if score > 0 && detail != "" {
		reason += "；" + detail
	}
	return score, reason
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
	if len(parts) == 3 && shared.IsHexString(parts[0]) && shared.IsHexString(parts[2]) && parts[1] != "" &&
		strings.Trim(parts[1], "0123456789") == "" {
		return true
	}
	switch len(password) {
	case 32, 40, 64, 96, 128:
		return shared.IsHexString(password)
	}
	return false
}

func auditMiddleware(d middlewareDiscovery) []model.PersistenceItem {
	return auditMiddlewareWithIntegrity(d, model.SourceScope{}, shared.NewPackageVerifier())
}

func auditMiddlewareWithIntegrity(d middlewareDiscovery, src model.SourceScope, verify shared.PkgFileVerifier) []model.PersistenceItem {
	return auditMiddlewareWithPHPPaths(d, src, verify, []string{"/usr/lib/php/*", "/usr/lib64/php/modules", "/usr/lib/php8/modules", "/usr/local/lib/php/extensions/*", "/usr/lib64/php-zts/modules"})
}

func auditMiddlewareWithPHPPaths(d middlewareDiscovery, src model.SourceScope, verify shared.PkgFileVerifier, phpPatterns []string) []model.PersistenceItem {
	phpExtDirs := map[string]string{}
	for _, x := range d.directives {
		if x.kind == "php" && x.name == "extension_dir" {
			phpExtDirs[x.base] = x.value
		}
	}
	var out []model.PersistenceItem
	seen := map[[3]string]bool{}
	add := func(x middlewareDirective, keyValue, value string, score int, reason string) {
		key := [3]string{x.path, x.name, keyValue}
		if score == 0 || seen[key] {
			return
		}
		seen[key] = true
		item := model.PersistenceItem{Category: PartAudit, Name: x.kind + " " + x.name, Command: value, Location: x.path}
		if (x.kind == "tomcat" || x.kind == "tongweb" || x.kind == "bes") && strings.HasSuffix(x.name, "管理账号") {
			item.Command, item.User = "", value
		}
		var risk shared.RiskAccumulator
		risk.Add(score, reason)
		item.RiskLevel, item.RiskScore, item.RiskReasons = risk.Result()
		out = append(out, item)
	}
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
				dir := phpExtDirs[x.base]
				paths := phpExtensionPaths(x, dir, phpPatterns)
				if len(paths) == 0 {
					paths = []string{""}
				}
				for _, resolved := range paths {
					score, reason := scorePHPExtension(x, dir, resolved, src, verify)
					add(x, cmp.Or(resolved, value), cmp.Or(resolved, value), score, reason)
				}
				continue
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
				if strings.HasPrefix(x.name, "WEB-INF ") {
					score, reason = 65, "应用 WEB-INF/web.xml 注册可疑 Web 组件，需核实来源"
				} else if !standardTomcatClass(value, true) {
					score, reason = 55, "全局 web.xml 注册非标准 Web 组件，需核实来源"
				}
			}
		case javaWildFly, javaWebLogic, javaWebSphere:
			if strings.HasPrefix(x.name, "WEB-INF ") {
				score, reason = 65, "应用 WEB-INF/web.xml 注册可疑 Web 组件，需核实来源"
			}
		case "tongweb", "bes":
			score, reason = scoreDomesticMiddleware(x)
		}
		add(x, x.value, value, score, reason)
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
		rel, err := filepath.Rel(shared.PathKey(root), shared.PathKey(path))
		if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}
