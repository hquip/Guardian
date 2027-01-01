package middleware

import (
	"bufio"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"guardian/collector/database"
	"guardian/collector/shared"
)

func defaultDomesticMiddlewareConfigs() []middlewareConfig {
	var configs []middlewareConfig
	add := func(kind, root string) {
		configs = append(configs, middlewareConfig{kind: kind, base: root})
	}
	if runtime.GOOS == "windows" {
		for _, drive := range []string{"C:", "D:", "E:"} {
			add("tongweb", drive+`\TongWeb*`)
			if drive != "E:" {
				add("bes", drive+`\BES*`)
				add("bes", drive+`\BES*\instances\*`)
			}
		}
	} else {
		for _, parent := range []string{"/opt", "/usr/local", "/home/*", "/app"} {
			add("tongweb", filepath.Join(parent, "TongWeb*"))
			add("tongweb", filepath.Join(parent, "tongweb*"))
			add("bes", filepath.Join(parent, "BES*"))
			add("bes", filepath.Join(parent, "BES*", "instances", "*"))
			add("bes", filepath.Join(parent, "bes*"))
			add("bes", filepath.Join(parent, "bes*", "instances", "*"))
		}
	}
	for _, env := range []struct{ name, kind string }{
		{"TONGWEB_HOME", "tongweb"}, {"TW_HOME", "tongweb"}, {"BES_HOME", "bes"}, {"BES_INSTANCE_HOME", "bes"},
	} {
		if root := os.Getenv(env.name); filepath.IsAbs(root) {
			add(env.kind, root)
			if env.name == "BES_HOME" {
				add("bes", filepath.Join(root, "instances", "*"))
			}
		}
	}
	return configs
}

func (r *middlewareReader) discoverDomesticMiddleware(c middlewareConfig) {
	if c.path != "" {
		c.path, _ = filepath.Abs(c.path)
		if c.base == "" {
			c.base = filepath.Dir(c.path)
			if filepath.Base(c.base) == "conf" {
				c.base = filepath.Dir(c.base)
			}
		}
		r.readDomesticMiddleware(c)
		r.readDomesticLayout(c)
		return
	}
	for _, base := range r.domesticInstallRoots(c.base) {
		key := [2]string{c.kind, shared.PathKey(base)}
		if r.domesticBases[key] {
			continue
		}
		c.base = base
		if c.kind == "tongweb" {
			c.path = filepath.Join(base, "conf", "tongweb.xml")
			_, err := os.Stat(c.path)
			r.readDomesticMiddleware(c)
			if err != nil {
				c.path = filepath.Join(base, "conf", "server.xml")
				if _, err := os.Stat(c.path); !errors.Is(err, os.ErrNotExist) {
					r.readDomesticMiddleware(c)
				}
			}
		} else {
			found := false
			for _, name := range []string{"conf/server.xml", "conf/bes-server.xml", "conf/server.config", "server.config"} {
				c.path = filepath.Join(base, filepath.FromSlash(name))
				if _, err := os.Stat(c.path); !errors.Is(err, os.ErrNotExist) {
					found = true
					r.readDomesticMiddleware(c)
				}
			}
			if !found {
				r.scope.NotFound(filepath.Join(base, "conf", "server.xml"), "未找到 BES 实例配置")
			}
		}
		r.readDomesticLayout(c)
	}
}

func (r *middlewareReader) domesticInstallRoots(pattern string) []string {
	if database.NonlocalPath(pattern) {
		r.scope.NoPermission("国产中间件安装目录", "不读取网络或设备路径")
		return nil
	}
	i := strings.IndexByte(pattern, '*')
	if i < 0 {
		if info, err := os.Stat(pattern); err != nil {
			r.recordMiddlewareFileErr(pattern, err, "无法读取中间件安装目录")
		} else if info.IsDir() {
			return []string{pattern}
		}
		return nil
	}
	parent, _ := filepath.Split(pattern[:i])
	part, rest, _ := strings.Cut(pattern[len(parent):], string(filepath.Separator))
	var roots []string
	for _, entry := range r.domesticReadDir(filepath.Clean(parent), false) {
		name, pat := entry.Name(), part
		if runtime.GOOS == "windows" {
			name, pat = strings.ToLower(name), strings.ToLower(pat)
		}
		ok, _ := filepath.Match(pat, name)
		if ok && (entry.IsDir() || entry.Type()&os.ModeSymlink != 0) {
			roots = append(roots, r.domesticInstallRoots(filepath.Join(parent, entry.Name(), rest))...)
			if len(roots) >= middlewareMaxConfigs {
				r.scope.HitLimit(pattern, middlewareMaxConfigs, "中间件安装目录数达到上限")
				return roots[:middlewareMaxConfigs]
			}
		}
	}
	return roots
}

func (r *middlewareReader) domesticReadDir(dir string, required bool) []os.DirEntry {
	const limit = 4096
	if r.domesticDirs == nil {
		r.domesticDirs = make(map[string][]os.DirEntry)
	}
	key := shared.PathKey(dir)
	if entries, ok := r.domesticDirs[key]; ok {
		return entries
	}
	if database.NonlocalPath(dir) {
		r.scope.NoPermission("国产中间件目录", "不读取网络或设备路径")
		return nil
	}
	// Do not open unexpected devices or pipes as directories.
	info, err := os.Stat(dir)
	if err != nil {
		if required || !errors.Is(err, os.ErrNotExist) {
			r.recordMiddlewareFileErr(dir, err, "无法读取中间件目录")
			r.domesticDirs[key] = nil
		}
		return nil
	}
	r.domesticDirs[key] = nil
	if !info.IsDir() {
		r.scope.NoPermission(dir, "中间件目录不是普通目录")
		return nil
	}
	f, err := os.Open(dir)
	if err != nil {
		r.recordMiddlewareFileErr(dir, err, "无法打开中间件目录")
		return nil
	}
	defer f.Close()
	entries, err := f.ReadDir(limit + 1)
	if err != nil && err != io.EOF {
		r.recordMiddlewareFileErr(dir, err, "无法枚举中间件目录")
	} else if len(entries) > limit {
		r.scope.HitLimit(dir, limit, "中间件目录条目数达到上限")
	} else {
		r.scope.Read(dir, len(entries), "中间件目录已枚举")
	}
	entries = entries[:min(limit, len(entries))]
	slices.SortFunc(entries, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	r.domesticDirs[key] = entries
	return entries
}

func domesticMiddlewarePath(base, value string) string {
	return domesticRelativePath(base, base, value)
}

func domesticRelativePath(base, relativeTo, value string) string {
	for _, key := range []string{
		"catalina.base", "tongweb.home", "tongweb.base", "TONGWEB_HOME", "TW_HOME", "com.bes.instanceRoot", "bes.home", "BES_HOME", "BES_INSTANCE_HOME",
	} {
		value = strings.ReplaceAll(value, "${"+key+"}", base)
		value = strings.ReplaceAll(value, "%"+key+"%", base)
	}
	p := middlewarePath(relativeTo, strings.TrimSpace(value))
	if database.NonlocalPath(p) {
		return ""
	}
	return p
}

func (r *middlewareReader) domesticLogFiles(dir string, patterns ...string) []string {
	var out []string
	for _, entry := range r.domesticReadDir(dir, true) {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		for _, pattern := range patterns {
			key := name
			if runtime.GOOS == "windows" {
				pattern, key = strings.ToLower(pattern), strings.ToLower(name)
			}
			ok, err := filepath.Match(pattern, key)
			if err != nil {
				r.scope.Unavailable(dir+" (日志匹配模式)", "无法解析配置的日志匹配模式")
				break
			}
			if ok {
				path := filepath.Join(dir, name)
				if info, err := os.Stat(path); err != nil {
					r.recordMiddlewareFileErr(path, err, "无法读取中间件日志属性")
				} else if !info.Mode().IsRegular() {
					r.scope.NoPermission(path, "中间件日志不是常规文件")
				} else {
					out = append(out, path)
				}
				break
			}
		}
	}
	return out
}

func (r *middlewareReader) domesticWebRoot(c middlewareConfig, value, mount string, container, automatic bool) string {
	if value == "" {
		return ""
	}
	path := domesticMiddlewarePath(c.base, value)
	if path == "" {
		r.scope.Unavailable(c.path+" (应用路径)", "无法安全解析中间件应用路径")
		return ""
	}
	if automatic && domesticRiskyPath(value) {
		r.directive(c, "可疑自动部署目录", "")
	}
	info, err := os.Stat(path)
	if err != nil {
		r.recordMiddlewareFileErr(path, err, "无法读取中间件应用路径")
		if !container && strings.EqualFold(filepath.Ext(path), ".war") {
			r.readMiddlewareWAR(c, path)
		}
		return path
	}
	if !info.IsDir() && !strings.EqualFold(filepath.Ext(path), ".war") {
		r.scope.NoPermission(path, "中间件应用不是目录或 WAR")
		return path
	}
	r.root(c.base, path, mount)
	if !info.IsDir() {
		r.domesticWAR(c, path, automatic)
		return path
	}
	webXML := func(app string) {
		r.readTomcatWebXML(middlewareConfig{c.kind, filepath.Join(app, "WEB-INF", "web.xml"), c.base}, true)
	}
	if !container {
		webXML(path)
		return path
	}
	for _, entry := range r.domesticReadDir(path, true) {
		app := filepath.Join(path, entry.Name())
		if strings.EqualFold(filepath.Ext(app), ".war") && !entry.IsDir() {
			r.domesticWAR(c, app, automatic)
			if entry.Type()&os.ModeSymlink != 0 {
				r.root(path, entry.Name(), "")
			}
		} else if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			webXML(app)
			if entry.Type()&os.ModeSymlink != 0 {
				if info, err := os.Stat(app); err != nil {
					r.recordMiddlewareFileErr(app, err, "无法读取中间件应用路径")
				} else if info.IsDir() {
					appMount := mount
					if !strings.EqualFold(entry.Name(), "ROOT") {
						appMount = strings.TrimSuffix(mount, "/") + "/" + entry.Name()
					}
					r.root(path, entry.Name(), appMount)
				}
			}
		}
		if strings.EqualFold(entry.Name(), "ROOT") && entry.IsDir() {
			r.root(path, entry.Name(), mount)
		}
	}
	return path
}

func (r *middlewareReader) domesticWAR(c middlewareConfig, path string, automatic bool) {
	r.readMiddlewareWAR(c, path)
	name := filepath.Base(path)
	if automatic && suspiciousMiddlewareName(name) {
		r.directive(middlewareConfig{c.kind, path, c.base}, "可疑自动部署 WAR", name)
	}
}

type domesticXML struct {
	XMLName  xml.Name
	Attrs    []xml.Attr    `xml:",any,attr"`
	Text     string        `xml:",chardata"`
	Children []domesticXML `xml:",any"`
}

var domesticKeySeparators = strings.NewReplacer("-", "", "_", "", ".", "")

func domesticKey(s string) string {
	return strings.ToLower(domesticKeySeparators.Replace(s))
}

func (n domesticXML) get(keys ...string) string {
	for _, key := range keys {
		for _, a := range n.Attrs {
			if domesticKey(a.Name.Local) == key {
				return strings.TrimSpace(a.Value)
			}
		}
		for _, child := range n.Children {
			if domesticKey(child.XMLName.Local) == key {
				return strings.TrimSpace(child.Text)
			}
		}
	}
	return ""
}

type domesticLog struct {
	directory, file, prefix, suffix string
}

func (r *middlewareReader) readDomesticMiddleware(c middlewareConfig) {
	r.readConfig(c.path, func(data []byte) error {
		if c.kind == "bes" && filepath.Base(c.path) == "server.config" {
			r.parseDomesticStartup(c, data)
		}
		var cfg domesticXML
		if err := xml.Unmarshal(data, &cfg); err != nil {
			return err
		}
		if cfg.XMLName.Local == "Server" {
			for _, child := range cfg.Children {
				if child.XMLName.Local == "Service" {
					if err := r.tomcatParser(c, filepath.Dir(c.path))(data); err != nil {
						return err
					}
					break
				}
			}
		}
		r.parseDomesticSite(c, cfg, nil, c.kind == "tongweb")
		return nil
	})
}

func (r *middlewareReader) parseDomesticSite(c middlewareConfig, root domesticXML, hosts []string, tongweb bool) {
	start := len(r.roots)
	var logs []domesticLog
	var walk func(domesticXML, bool)
	walk = func(n domesticXML, isRoot bool) {
		switch domesticKey(n.XMLName.Local) {
		case "virtualhost", "virtualserver":
			if !isRoot {
				name := n.get("name", "id", "hostname")
				aliases := strings.FieldsFunc(n.get("aliases", "hosts", "alias"), func(ch rune) bool { return ch == ',' || ch == ' ' })
				r.parseDomesticSite(c, n, append([]string{name}, aliases...), tongweb)
				return
			}
			disabled := domesticDisabled(n.get("autodeploy"))
			if disabled {
				r.disableDomesticAutoDeployment(c, "autodeploy")
			}
			r.domesticWebRoot(c, n.get("appbase", "applicationdirectory"), "", true, !disabled)
			if !domesticDisabled(n.get("accesslogenabled", "accesslog")) {
				if dir := n.get("accesslogdirectory", "accesslogdir"); dir != "" {
					if tongweb {
						dir = domesticRelativePath(c.base, filepath.Join(c.base, "logs", "access"), dir)
						if dir == "" {
							r.scope.Unavailable(c.path+" (虚拟主机访问日志目录)", "无法安全解析访问日志目录")
						}
					}
					if dir != "" {
						logs = append(logs, domesticLog{directory: dir})
					}
				}
			}
		case "webapp", "webapplication":
			value := n.get("location", "docbase", "directory", "path")
			if value == "" && tongweb {
				if appRoot := n.get("approot"); appRoot != "" {
					value = domesticRelativePath(c.base, filepath.Join(c.base, "deployment"), appRoot)
					if value == "" {
						r.scope.Unavailable(c.path+" (应用路径)", "无法安全解析中间件应用路径")
					}
				}
			}
			r.domesticWebRoot(c, value, n.get("contextroot", "contextpath"), false, false)
		case "autodeploy", "hotdeploy", "hotdeployconfig":
			if !domesticDisabled(n.get("enabled", "enable")) {
				value := n.get("directory", "location", "path", "appbase")
				r.domesticWebRoot(c, value, "", true, true)
			} else {
				r.disableDomesticAutoDeployment(c, "autodeploy")
				if c.kind == "bes" {
					r.disableDomesticAutoDeployment(c, "hotdeploy")
				}
			}
		case "accesslog", "accesslogconfig":
			if !domesticDisabled(n.get("enabled", "enable", "globalaccesslogenabled")) {
				logs = append(logs, domesticLog{n.get("directory", "logdirectory", "logdir"), n.get("path", "location", "file", "filename"), n.get("prefix", "fileprefix"), n.get("suffix", "filesuffix")})
			}
		case "valve", "filter", "servlet", "listener":
			name := strings.ToLower(n.XMLName.Local)
			class := n.get("classname", "class", "clazz", domesticKey(name+"-class"))
			if class == "" && name == "valve" {
				class = strings.TrimSpace(n.Text)
			}
			class, _, _ = strings.Cut(class, ",")
			if class != "" {
				r.directive(c, name, strings.TrimSpace(class))
			}
			if name == "valve" && strings.HasPrefix(class, "com.tongweb.") && strings.HasSuffix(class, "AccessLogValve") {
				logs = append(logs, domesticLog{directory: n.get("directory"), prefix: n.get("prefix"), suffix: n.get("suffix")})
			}
		}
		for _, child := range n.Children {
			walk(child, false)
		}
	}
	walk(root, true)
	for _, cfg := range logs {
		r.domesticAccessLog(c, cfg, r.roots[start:], hosts)
	}
}

func domesticDisabled(value string) bool {
	switch strings.ToLower(value) {
	case "false", "off", "no", "0":
		return true
	}
	return false
}

func (r *middlewareReader) disableDomesticAutoDeployment(c middlewareConfig, directory string) {
	if r.domesticAutoDisabled == nil {
		r.domesticAutoDisabled = make(map[[3]string]bool)
	}
	r.domesticAutoDisabled[[3]string{c.kind, shared.PathKey(c.base), directory}] = true
}

func (r *middlewareReader) domesticAccessLog(c middlewareConfig, cfg domesticLog, roots []middlewareRoot, hosts []string) {
	var files []string
	if cfg.file != "" {
		base := c.base
		if cfg.directory != "" {
			base = domesticMiddlewarePath(base, cfg.directory)
			if base == "" {
				r.scope.Unavailable(c.path+" (访问日志目录)", "无法安全解析访问日志目录")
				return
			}
		}
		path := domesticMiddlewarePath(base, cfg.file)
		if path == "" {
			r.scope.Unavailable(c.path+" (访问日志路径)", "无法安全解析访问日志路径")
			return
		}
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			cfg.directory = path
		} else {
			cfg.directory = ""
			files = r.domesticLogFiles(filepath.Dir(path), filepath.Base(path)+"*")
			if len(files) == 0 {
				if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
					r.scope.NotFound(path, "未找到配置的访问日志")
				}
			}
		}
	}
	if cfg.file == "" || cfg.directory != "" {
		directory := cfg.directory
		if directory == "" {
			directory = "logs"
		}
		if dir := domesticMiddlewarePath(c.base, directory); dir != "" {
			prefix := cfg.prefix
			if prefix == "" {
				prefix = "access"
			}
			files = append(files, r.domesticLogFiles(dir, prefix+"*"+cfg.suffix+"*")...)
		} else {
			r.scope.Unavailable(c.path+" (访问日志目录)", "无法安全解析访问日志目录")
		}
	}
	r.accessLogs = append(r.accessLogs, files...)
	for _, path := range files {
		r.bindAccessLog(path, roots, hosts)
	}
}

func (r *middlewareReader) readDomesticLayout(c middlewareConfig) {
	key := [2]string{c.kind, shared.PathKey(c.base)}
	if r.domesticBases == nil {
		r.domesticBases = make(map[[2]string]bool)
	}
	if r.domesticBases[key] {
		return
	}
	r.domesticBases[key] = true
	conf := filepath.Join(c.base, "conf")
	r.readTomcatWebXML(middlewareConfig{c.kind, filepath.Join(conf, "web.xml"), c.base}, false)
	deployments := []string{"webapps", "autodeploy"}
	serverLogs := []string{"server.log*"}
	users := []string{"tomcat-users.xml"}
	startup := []string{"bin/startserver.sh"}
	if c.kind == "tongweb" {
		deployments = append(deployments, "deployment")
		serverLogs = append(serverLogs, "tongweb*.log*", "console*.log*")
		users = append(users, "security/users.xml", "users.xml", "console.xml")
		startup = append(startup, "bin/startserver.bat", "bin/external.vmoptions", "conf/tongweb.vmoptions")
	} else {
		deployments = append(deployments, "deployments", "hotdeploy")
		serverLogs = append(serverLogs, "catalina.*", "localhost.*.log*")
		users = append(users, "bes-users.xml", "admin-users.xml")
		startup = append(startup, "bin/startserver", "bin/besenv.sh", "conf/jvm.options")
		path := filepath.Join(conf, "server.config")
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			r.readDomesticMiddleware(middlewareConfig{c.kind, path, c.base})
		}
	}
	for _, deployment := range deployments {
		automatic := (deployment == "autodeploy" || deployment == "hotdeploy") &&
			!r.domesticAutoDisabled[[3]string{c.kind, shared.PathKey(c.base), deployment}]
		r.domesticWebRoot(c, deployment, "", true, automatic)
	}
	logs := filepath.Join(c.base, "logs")
	r.tomcatLogs = append(r.tomcatLogs, r.domesticLogFiles(logs, serverLogs...)...)
	r.accessLogs = append(r.accessLogs, r.domesticLogFiles(logs, "access*.log*", "access*.txt*")...)
	if c.kind == "tongweb" {
		for _, entry := range r.domesticReadDir(logs, true) {
			if entry.Name() == "access" && (entry.IsDir() || entry.Type()&os.ModeSymlink != 0) {
				r.accessLogs = append(r.accessLogs, r.domesticLogFiles(filepath.Join(logs, "access"), "access*.log*", "access*.txt*")...)
				break
			}
		}
	}
	for _, name := range users {
		r.readDomesticUsers(middlewareConfig{c.kind, filepath.Join(conf, filepath.FromSlash(name)), c.base})
	}
	for _, name := range startup {
		item := middlewareConfig{c.kind, filepath.Join(c.base, filepath.FromSlash(name)), c.base}
		r.readConfig(item.path, func(data []byte) error { return r.parseDomesticStartup(item, data) })
	}
}

func parseTongWebAccess(line string) (webHit, bool) {
	fields := strings.Fields(line)
	if len(fields) != 5 || len(fields[0]) != 17 || !strings.HasPrefix(fields[1], "/") || net.ParseIP(fields[3]) == nil ||
		strings.Trim(fields[2], "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" || strings.Trim(fields[4], "0123456789") != "" {
		return webHit{}, false
	}
	t, err := time.ParseInLocation("20060102150405.000", fields[0][:14]+"."+fields[0][14:], time.Local)
	if err != nil {
		return webHit{}, false
	}
	return webHit{ip: fields[3], tm: t.Format(time.RFC3339Nano), path: fields[1]}, true
}

var domesticAgent = regexp.MustCompile(`(?i)-(?:javaagent|agentpath):\s*(?:"([^"]+)"|'([^']+)'|([^\s"';<>|]+))`)
var domesticXMLComment = regexp.MustCompile(`(?s)<!--.*?(?:-->|$)`)
var domesticStartupCommand = regexp.MustCompile(`(?i)\b(?:curl|wget|invoke-webrequest)\b[^|\r\n]*\|\s*(?:[\w/.-]+/)?(?:ba)?sh\b|\b(?:nohup\s+)?/(?:var/)?tmp/[^\s]+\.(?:sh|py)\b|/dev/shm/[^\s]+\.(?:sh|py)\b|\bpowershell(?:\.exe)?\s+[^\r\n]*-(?:enc|encodedcommand)\b`)

func domesticRiskyPath(value string) bool {
	value = "/" + strings.TrimPrefix(strings.ToLower(strings.ReplaceAll(value, "\\", "/")), "/")
	for _, pattern := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/appdata/local/temp/", "/windows/temp/"} {
		if strings.Contains(value, pattern) || value == strings.TrimSuffix(pattern, "/") {
			return true
		}
	}
	return strings.Contains(value, "%temp%") || strings.Contains(value, "${tmpdir}")
}

func (r *middlewareReader) parseDomesticStartup(c middlewareConfig, data []byte) error {
	if filepath.Base(c.path) == "server.config" {
		data = domesticXMLComment.ReplaceAll(data, []byte(" "))
	}
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 4096), middlewareConfigSize+1)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		lower := strings.ToLower(line)
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "::") || strings.HasPrefix(lower, "rem ") ||
			strings.HasPrefix(line, "<!--") {
			continue
		}
		for _, match := range domesticAgent.FindAllStringSubmatch(line, -1) {
			var target string
			for _, group := range match[1:] {
				if group != "" {
					target, _, _ = strings.Cut(group, "=")
					break
				}
			}
			if domesticRiskyPath(target) || suspiciousMiddlewareName(target) {
				option, _, _ := strings.Cut(match[0], ":")
				r.directive(c, "可疑 JVM 代理", strings.ToLower(option))
			}
		}
		if domesticStartupCommand.MatchString(line) {
			r.directive(c, "可疑启动命令", "")
		}
	}
	return sc.Err()
}

func (r *middlewareReader) readDomesticUsers(c middlewareConfig) {
	r.readConfig(c.path, func(data []byte) error {
		var cfg domesticXML
		if err := xml.Unmarshal(data, &cfg); err != nil {
			return err
		}
		var walk func(domesticXML)
		walk = func(n domesticXML) {
			switch domesticKey(n.XMLName.Local) {
			case "user", "account", "admin", "administrator":
				name := n.get("username", "name", "login", "userid")
				if name != "" && !domesticDisabled(n.get("enabled")) {
					roles := n.get("roles", "role")
					if filepath.Base(c.path) != "tomcat-users.xml" || roles == "" || domesticAdminRoles(roles) {
						pw := n.get("password", "passwd", "pwd")
						switch {
						case weakTomcatPassword(name, pw), strings.EqualFold(pw, "thanos123.com"),
							strings.EqualFold(pw, "twns123.com"), strings.EqualFold(pw, "B#2008_2108#bes"),
							strings.EqualFold(pw, "B#2008_2108#es"):
							r.directive(c, "弱口令管理账号", name)
						case !domesticProtectedPassword(pw):
							r.directive(c, "疑似明文口令管理账号", name)
						}
					}
				}
			}
			for _, child := range n.Children {
				walk(child)
			}
		}
		walk(cfg)
		return nil
	})
}

func domesticAdminRoles(roles string) bool {
	for _, role := range strings.FieldsFunc(strings.ToLower(roles), func(ch rune) bool { return ch == ',' || ch == ' ' }) {
		if strings.Contains(role, "admin") || strings.HasPrefix(role, "manager") {
			return true
		}
	}
	return false
}

func domesticProtectedPassword(value string) bool {
	return encodedTomcatPassword(value) || strings.HasPrefix(value, "${") && strings.HasSuffix(value, "}") ||
		strings.HasPrefix(value, "ENC(") && strings.HasSuffix(value, ")") || strings.HasPrefix(value, "$2a$") ||
		strings.HasPrefix(value, "$2b$") || strings.HasPrefix(value, "$argon2")
}

func scoreDomesticMiddleware(x middlewareDirective) (int, string) {
	switch x.name {
	case "弱口令管理账号":
		return 70, "管理账号使用默认或弱口令"
	case "疑似明文口令管理账号":
		return 45, "管理账号配置可能含明文口令"
	case "可疑 JVM 代理":
		return 75, "启动项从临时目录或可疑路径加载 JVM 代理"
	case "可疑启动命令":
		return 75, "启动项包含下载执行、编码命令或临时目录脚本特征"
	case "可疑自动部署 WAR":
		return 65, "自动部署目录存在命名可疑的 WAR"
	case "可疑自动部署目录":
		return 65, "自动部署从临时目录加载应用"
	}
	if strings.HasPrefix(x.name, "WEB-INF ") || suspiciousMiddlewareName(x.value) {
		return 70, "配置注册可疑 Web 组件，需核实来源"
	}
	if !standardTomcatClass(x.value, true) && !strings.HasPrefix(x.value, "com.tongweb.") &&
		!strings.HasPrefix(x.value, "com.bes.") && !strings.HasPrefix(x.value, "com.baolande.") {
		return 45, "配置注册非标准 Web 组件，需核实来源"
	}
	return 0, ""
}
