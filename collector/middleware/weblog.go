package middleware

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// weblogPaths 返回常见 Web 访问日志路径（含通配，自动展开 + 去重）。
func weblogPaths() []string {
	pats := []string{
		// Linux · Apache
		"/var/log/apache2/access.log", "/var/log/apache2/access.log.1",
		"/var/log/apache2/other_vhosts_access.log", "/var/log/apache2/*access*.log",
		"/var/log/httpd/access_log", "/var/log/httpd/access_log.1", "/var/log/httpd/*access*",
		// Linux · Nginx
		"/var/log/nginx/access.log", "/var/log/nginx/access.log.1",
		"/var/log/nginx/*access*.log", "/usr/local/nginx/logs/access.log",
		// 宝塔 / 常见面板
		"/www/wwwlogs/*.log", "/www/server/nginx/logs/*.log",
		// Windows · IIS（W3C 格式，已支持解析）
		`C:\inetpub\logs\LogFiles\*\*.log`, `C:\Windows\System32\LogFiles\W3SVC*\*.log`,
		// Windows · Nginx / phpstudy
		`C:\nginx\logs\access.log`, `C:\phpstudy_pro\Extensions\*\logs\*access*.log`,
		// Tomcat / Java 中间件（access 日志多为 Common/Combined）
		"/opt/tomcat/logs/localhost_access_log*.txt", "/usr/local/tomcat/logs/localhost_access_log*.txt",
		"/var/log/tomcat*/localhost_access_log*.txt", "/var/log/tomcat*/*access*.log",
		"/opt/*/logs/localhost_access_log*.txt", "/usr/local/tomcat/logs/*access*",
		"/var/log/jetty/*request*.log", "/opt/jetty/logs/*request*.log",
		`C:\tomcat*\logs\localhost_access_log*.txt`, `D:\tomcat*\logs\localhost_access_log*.txt`,
		// OpenResty / Lighttpd / Caddy / HAProxy
		"/usr/local/openresty/nginx/logs/*access*.log",
		"/var/log/lighttpd/*access*.log", "/var/log/caddy/*.log",
		"/var/log/haproxy.log", "/var/log/haproxy/*.log",
		// 滚动压缩日志(.gz)
		"/var/log/nginx/*access*.log.*.gz", "/var/log/apache2/*access*.log.*.gz",
		"/var/log/httpd/*access*.gz", "/www/wwwlogs/*.log.gz",
	}
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range pats {
		if strings.ContainsAny(p, "*?[") {
			matches, _ := filepath.Glob(p)
			for _, m := range matches {
				add(m)
			}
		} else {
			add(p)
		}
	}
	return out
}

// scannerUA 自动化扫描 / 攻击工具的 User-Agent 特征（小写匹配）。
var scannerUA = []string{
	"sqlmap", "nikto", "nmap", "masscan", "gobuster", "dirbuster", "dirb",
	"wpscan", "hydra", "acunetix", "nessus", "nuclei", "xray", "awvs",
	"zgrab", "feroxbuster", "ffuf", "whatweb", "openvas", "netsparker",
	"wfuzz", "antsword", "behinder", "go-http-client", "python-requests",
}

// suspiciousReqSigs 请求路径 / 查询串里的攻击特征（小写匹配）。
var suspiciousReqSigs = []string{
	"../", "..%2f", "..%5c", "/etc/passwd", "/etc/shadow", "win.ini",
	"union select", "union+select", "' or ", "%27 or", " or 1=1", "or+1=1",
	"sleep(", "benchmark(", "extractvalue(", "updatexml(",
	"<script", "%3cscript", "onerror=", "javascript:",
	"eval(", "base64_decode", "phpinfo", "call_user_func",
	"c99", "r57", "webshell", "cmd=", "antsword", "chopper",
	"${jndi:", "/bin/bash", "/dev/tcp",
}

const (
	weblogMaxLinesPerFile = 400000 // 单文件解析行数上限，防超大日志拖慢
	weblogMaxFiles        = 60     // 解析文件数上限
	weblogMaxItems        = 200    // 上报条数上限
	webURIMaxClients      = 50000
)

// reAccess 解析 Apache/Nginx/Tomcat/Lighttpd 的 combined/common 日志：
// IP - - [time] "METHOD path PROTO" status size "referer" "user-agent"
var reAccess = regexp.MustCompile(`^(\S+) \S+ \S+ \[([^\]]*)\] "[A-Z]+ ([^"]*?) [^"]*" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?`)

// webHit 一行访问日志解析出的关键字段（跨格式统一）。
type webHit struct{ ip, tm, path, status, ua, host, upstream, upstreamAddr string }

func normalizeWebHost(value string) string {
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	value = strings.ToLower(strings.TrimSuffix(value, "."))
	if value == "-" || strings.ContainsAny(value, " /\\\t\r\n") {
		return ""
	}
	return value
}

// parseCLF 解析 Apache/Nginx/Tomcat 的 Common/Combined 格式。
func parseCLF(line string) (webHit, bool) {
	m := reAccess.FindStringSubmatch(line)
	host := ""
	if m == nil {
		prefix, rest, ok := strings.Cut(line, " ")
		if !ok {
			return webHit{}, false
		}
		m = reAccess.FindStringSubmatch(rest)
		if m == nil || net.ParseIP(m[1]) == nil {
			return webHit{}, false
		}
		host = normalizeWebHost(prefix)
	}
	return webHit{ip: m[1], tm: m[2], path: m[3], status: m[4], ua: m[5], host: host}, true
}

// parseJSONLine 解析 JSON 格式访问日志（现代 nginx log_format / K8s ingress / Caddy 等），
// 兼容多种常见字段名。
func parseJSONLine(line string) (webHit, bool) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] != '{' {
		return webHit{}, false
	}
	var o map[string]interface{}
	if json.Unmarshal([]byte(line), &o) != nil {
		return webHit{}, false
	}
	get := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := o[k]; ok {
				switch t := v.(type) {
				case string:
					if t != "" {
						return t
					}
				case float64:
					return strconv.FormatFloat(t, 'f', -1, 64)
				}
			}
		}
		return ""
	}
	ip := get("remote_addr", "clientip", "client_ip", "remoteIP", "client", "ip", "c-ip")
	if xff := get("http_x_forwarded_for", "x_forwarded_for", "xff"); xff != "" && (ip == "" || ip == "-") {
		ip = strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	path := ""
	if req := get("request", "request_line"); req != "" {
		if parts := strings.Fields(req); len(parts) >= 2 {
			path = parts[1] // METHOD path PROTO
		} else {
			path = req
		}
	} else {
		path = get("uri", "request_uri", "path", "url", "cs-uri-stem")
		if q := get("args", "query", "query_string"); q != "" && q != "-" {
			path += "?" + q
		}
	}
	status := get("status", "sc-status", "response_code", "code", "resp_status")
	ua := get("http_user_agent", "user_agent", "agent", "useragent")
	tm := get("time", "time_local", "time_iso8601", "timestamp", "@timestamp", "date", "ts")
	if ip == "" && path == "" {
		return webHit{}, false
	}
	var host string
	for _, key := range []string{"host", "http_host", "cs-host", "server_name", "vhost"} {
		if host = normalizeWebHost(get(key)); host != "" {
			break
		}
	}
	return webHit{ip: ip, tm: tm, path: path, status: status, ua: ua, host: host,
		upstream: get("upstream"), upstreamAddr: get("upstream_addr")}, true
}

// parseW3CFields 解析 IIS W3C 日志的「#Fields:」指令，建立 列名→位置 映射（列名小写）。
func parseW3CFields(line string) map[string]int {
	parts := strings.Fields(line) // ["#Fields:", "date", "time", "c-ip", ...]
	idx := map[string]int{}
	for i, p := range parts {
		if i == 0 {
			continue // 跳过 "#Fields:"
		}
		idx[strings.ToLower(p)] = i - 1
	}
	return idx
}

// parseW3C 按 #Fields 列映射解析一行 IIS W3C 日志（空格分隔，"-" 表示空）。
func parseW3C(line string, idx map[string]int) (webHit, bool) {
	if idx == nil {
		return webHit{}, false
	}
	f := strings.Fields(line)
	at := func(name string) string {
		if i, ok := idx[name]; ok && i < len(f) {
			if v := f[i]; v != "-" {
				return v
			}
		}
		return ""
	}
	ip := at("c-ip")
	if ip == "" {
		ip = at("x-forwarded-for")
	}
	path := at("cs-uri-stem")
	if q := at("cs-uri-query"); q != "" {
		path += "?" + q
	}
	ua := strings.ReplaceAll(at("cs(user-agent)"), "+", " ") // W3C 用 + 代替空格
	tm := strings.TrimSpace(at("date") + " " + at("time"))
	if ip == "" && path == "" {
		return webHit{}, false
	}
	host := normalizeWebHost(at("cs-host"))
	if host == "" {
		host = normalizeWebHost(at("s-sitename"))
	}
	return webHit{ip: ip, tm: tm, path: path, status: at("sc-status"), ua: ua, host: host}, true
}

// parseWebLine 依次尝试 IIS W3C(需表头) / CLF·Combined / JSON 三种格式。
func parseWebLine(line string, w3cIdx map[string]int) (webHit, bool) {
	if w3cIdx != nil {
		if h, ok := parseW3C(line, w3cIdx); ok {
			return h, true
		}
	}
	if h, ok := parseCLF(line); ok {
		return h, true
	}
	return parseJSONLine(line)
}

// openWebLog 打开日志文件，.gz 自动解压。
func openWebLog(fp string) (io.ReadCloser, error) {
	f, err := os.Open(fp)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(strings.ToLower(fp), ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			return nil, err
		}
		return &gzLog{f: f, gz: gz}, nil
	}
	return f, nil
}

type gzLog struct {
	f  *os.File
	gz *gzip.Reader
}

func (g *gzLog) Read(p []byte) (int, error) { return g.gz.Read(p) }
func (g *gzLog) Close() error               { g.gz.Close(); return g.f.Close() }

type webLogAgg struct {
	hits         int
	bad4xx       int
	ua           string
	lastTime     string
	paths        map[string]bool
	scanner      bool
	suspPath     string
	sampleTime   string
	sampleSource string
	suspKinds    map[string]bool
	sensitive    bool
	metadata     string
}

// CollectWebAccessLog 解析 Web 访问日志，按来源 IP 聚合，识别扫描器 / 目录爆破 /
// 对 Webshell·敏感路径的访问 / SQL 注入·路径穿越特征，作为可疑来源上报。
func CollectWebAccessLog(days int) []model.WebLogItem {
	scope := shared.SourceFor(model.DimWebLog, PartAccessLog)
	d := discoverMiddleware(defaultMiddlewareConfigs(), model.SourceScope{})
	roots := d.roots
	for _, p := range WebRoots {
		if filepath.IsAbs(p) {
			roots = append(roots, middlewareRoot{directory: p})
		}
	}
	return collectWebAccessLog(days, shared.DedupPaths(d.accessLogs, weblogPaths()), roots, scope, d.AccessLogRoots, d.accessLogHosts)
}

func collectWebAccessLog(days int, files []string, roots []middlewareRoot, scope model.SourceScope, bindings map[string][]middlewareRoot, hosts map[string]map[string][]middlewareRoot) []model.WebLogItem {
	// fallback 传 0：访问日志本身按时间滚动切割，默认解析全部而不设窗口。命令行 -days
	// 给了全局口径时才截断——那是用户明确要求的范围，不是这里替他缩小覆盖面。
	days = shared.EffectiveDays(days, 0)
	var cutoff time.Time
	if days > 0 { // 仅「近N天」时按时间截断；days<=0 解析全部
		cutoff = time.Now().AddDate(0, 0, -days)
	}
	files = selectWebLogFiles(files, weblogMaxFiles, time.Time{}, scope, "Web 访问日志文件列表")
	roots = existingMiddlewareRoots(roots)
	aggs := map[string]*webLogAgg{}
	source := map[string]string{}
	type route struct{ log, host, uri string }
	type request struct {
		ip string
		route
	}
	requests := map[request]string{}
	hits := map[route]int{}
	fileRoots := map[string][]middlewareRoot{}
	hostRoots := map[string]map[string][]middlewareRoot{}
	uriLimit := false
	var out []model.WebLogItem
	var floods []model.WebLogItem

	for _, fp := range files {
		key := webLogPathKey(fp)
		bound, ok := bindings[key]
		if ok && len(bound) > 0 {
			fileRoots[fp] = existingMiddlewareRoots(bound)
		} else {
			fileRoots[fp] = roots
		}
		if len(hosts[key]) != 0 {
			hostRoots[fp] = make(map[string][]middlewareRoot)
			for host, bound := range hosts[key] {
				hostRoots[fp][host] = existingMiddlewareRoots(bound)
			}
		}
		rc, err := openWebLog(fp)
		if err != nil {
			recordWebLogError(scope, fp, 0, err)
			continue
		}
		sc := bufio.NewScanner(rc)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		lines := 0
		hitLineLimit := false
		var flood webFlood
		var lastTime string
		var parsedTime time.Time
		var timeOK bool
		var w3cIdx map[string]int // 每文件独立的 IIS W3C 列映射（遇 #Fields: 重建）
		for sc.Scan() {
			lines++
			if lines > weblogMaxLinesPerFile {
				hitLineLimit = true
				break
			}
			line := sc.Text()
			if strings.HasPrefix(line, "#") { // IIS W3C 指令行（#Fields/#Software/#Date…）
				if strings.HasPrefix(strings.ToLower(line), "#fields:") {
					w3cIdx = parseW3CFields(line)
				}
				continue
			}
			h, ok := parseWebLine(line, w3cIdx)
			if !ok || h.ip == "" {
				continue
			}
			ip, tm, path, status, ua := h.ip, h.tm, h.path, h.status, h.ua
			if tm != lastTime {
				lastTime = tm
				parsedTime, timeOK = webLogTime(tm)
			}
			if timeOK {
				if days > 0 && parsedTime.Before(cutoff) {
					continue
				}
				flood.add(parsedTime, h)
			}
			a := aggs[ip]
			if a == nil {
				a = &webLogAgg{paths: map[string]bool{}, suspKinds: map[string]bool{}}
				aggs[ip] = a
				source[ip] = fp
			}
			a.hits++
			a.lastTime = tm
			var metadata string
			for _, target := range []string{path, h.host, h.upstreamAddr, h.upstream} {
				if metadata = shared.CloudMetadataIndicator(target, false); metadata != "" {
					break
				}
			}
			if metadata != "" {
				a.metadata = metadata
				a.suspPath = metadata
				a.sampleTime, a.sampleSource = tm, fp
			}
			if ua != "" && metadata == "" {
				a.ua = ua
			}
			a.paths[path] = true
			if status == "200" && (len(fileRoots[fp]) > 0 || len(hostRoots[fp]) > 0) {
				if uri := webDiskURI(path); uri != "" {
					k := request{ip, route{fp, h.host, uri}}
					if _, seen := requests[k]; seen || len(requests) < webURIMaxClients {
						requests[k] = tm
						if hits[k.route] < 3 {
							hits[k.route]++
						}
					} else {
						uriLimit = true
					}
				}
			}
			if len(status) == 3 && status[0] == '4' {
				a.bad4xx++
			}
			lp := strings.ToLower(path)
			if _, ok := shared.MatchAny(strings.ToLower(ua), scannerUA); ok && metadata == "" {
				a.scanner = true
			}
			if hit, ok := shared.MatchAny(lp, suspiciousReqSigs); ok {
				a.suspKinds[hit] = true
				if a.suspPath == "" {
					a.suspPath = path
					a.sampleTime, a.sampleSource = tm, fp
				}
			}
			if _, ok := shared.MatchAny(lp, shared.SensitivePaths); ok {
				a.sensitive = true
				if a.suspPath == "" {
					a.suspPath = path
					a.sampleTime, a.sampleSource = tm, fp
				}
			}
		}
		switch {
		case hitLineLimit:
			scope.HitLimit(fp, weblogMaxLinesPerFile, "访问日志行数达到上限")
		case sc.Err() != nil:
			recordWebLogError(scope, fp, lines, sc.Err())
		default:
			scope.Read(fp, lines, "访问日志已读取")
		}
		rc.Close()
		if flood.limited {
			scope.HitLimit(fp+" (L7 CC/DDoS)", webFloodMaxKeys, "DDoS 请求聚合达到上限")
		}
		floods = append(floods, flood.findings(fp)...)
	}
	if uriLimit {
		scope.HitLimit("日志-磁盘交叉比对", len(requests), "来源与 URI 组合数达到上限")
	}
	missing := map[route]bool{}
	for key, n := range hits {
		bound, ok := hostRoots[key.log][key.host]
		if !ok {
			bound = fileRoots[key.log]
		}
		if n >= 3 && missingWebURI(key.uri, bound) {
			missing[key] = true
		}
	}
	samples := map[string]route{}
	for req, tm := range requests {
		picked := samples[req.ip]
		if missing[req.route] && (picked.uri == "" || webDiskRisk(req.uri) > webDiskRisk(picked.uri) ||
			(webDiskRisk(req.uri) == webDiskRisk(picked.uri) && (req.uri < picked.uri || req.uri == picked.uri &&
				(req.log < picked.log || req.log == picked.log && req.host < picked.host)))) {
			samples[req.ip] = req.route
			a := aggs[req.ip]
			a.suspPath, a.lastTime, source[req.ip] = req.uri, tm, req.log
			a.sampleTime, a.sampleSource = tm, req.log
		}
	}

	for ip, a := range aggs {
		var r shared.RiskAccumulator
		if uri := samples[ip].uri; uri != "" {
			r.Add(webDiskRisk(uri), "日志-磁盘交叉比对：URI 持续返回 200 但磁盘 Web 根目录无对应文件，疑似内存马（也可能是动态路由）")
		}
		if a.scanner {
			r.Add(60, "扫描/攻击工具 UA: "+a.ua)
		}
		if len(a.suspKinds) > 0 {
			kinds := make([]string, 0, len(a.suspKinds))
			for k := range a.suspKinds {
				kinds = append(kinds, k)
			}
			r.Add(55, "请求含攻击特征(注入/穿越/Webshell): "+strings.Join(kinds, " "))
		}
		if a.sensitive {
			r.Add(25, "探测敏感路径(后台/.env/.git/phpmyadmin 等)")
		}
		if a.metadata != "" {
			r.Add(70, "请求涉及云元数据端点（T1552.005）: "+a.metadata)
		}
		switch {
		case a.bad4xx >= 50:
			r.Add(40, "大量 4xx 响应("+shared.Itoa(a.bad4xx)+")，疑似目录爆破/探测")
		case a.bad4xx >= 20:
			r.Add(20, shared.Itoa(a.bad4xx)+" 个 4xx 响应，疑似探测")
		}
		if len(a.paths) >= 200 {
			r.Add(30, "访问 "+shared.Itoa(len(a.paths))+" 个不同路径，疑似目录扫描")
		}
		if r.Score == 0 {
			continue // 只上报可疑来源
		}
		if shared.IsPublicIP(ip) {
			r.Add(10, "来源为公网 IP")
		}
		item := model.WebLogItem{
			Source:       source[ip],
			ClientIP:     ip,
			Hits:         a.hits,
			Bad4xx:       a.bad4xx,
			Paths:        len(a.paths),
			UserAgent:    a.ua,
			SamplePath:   a.suspPath,
			SampleTime:   a.sampleTime,
			SampleSource: a.sampleSource,
			LastTime:     a.lastTime,
		}
		item.RiskLevel, item.RiskScore, item.RiskReasons = r.Result()
		out = append(out, item)
	}

	less := func(a, b model.WebLogItem) bool {
		if a.RiskScore != b.RiskScore {
			return a.RiskScore > b.RiskScore
		}
		if a.ClientIP != b.ClientIP {
			return a.ClientIP < b.ClientIP
		}
		if a.SampleTime != b.SampleTime {
			return a.SampleTime < b.SampleTime
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return strings.Join(a.RiskReasons, "") < strings.Join(b.RiskReasons, "")
	}
	sort.Slice(out, func(i, j int) bool { return less(out[i], out[j]) })
	if len(out) > weblogMaxItems {
		scope.HitLimit(PartAccessLog, weblogMaxItems, "风险条目达到上报上限")
		out = out[:weblogMaxItems]
	}
	const floodLimit = 12
	sort.Slice(floods, func(i, j int) bool {
		a, b := floods[i], floods[j]
		if a.RiskScore == b.RiskScore && a.Hits != b.Hits {
			return a.Hits > b.Hits
		}
		return less(a, b)
	})
	if len(floods) > floodLimit {
		scope.HitLimit(PartAccessLog+" (L7 CC/DDoS)", floodLimit, "DDoS 峰值窗口达到独立上报上限")
		floods = floods[:floodLimit]
	}
	out = append(out, floods...)
	sort.Slice(out, func(i, j int) bool { return less(out[i], out[j]) })
	return out
}

func webDiskURI(raw string) string {
	if !strings.HasPrefix(raw, "/") || len(raw) > 8192 {
		return ""
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil || strings.ContainsAny(u.Path, "\\:\x00\r\n") || path.Clean(u.Path) != u.Path {
		return ""
	}
	switch strings.ToLower(u.Path) {
	case "/", "/health", "/healthz", "/ready", "/readyz", "/livez", "/status", "/metrics", "/favicon.ico", "/robots.txt":
		return ""
	}
	return u.Path
}

func webDiskRisk(uri string) int {
	switch strings.ToLower(path.Ext(uri)) {
	case ".jsp", ".jspx", ".php", ".asp", ".aspx", ".ashx", ".asmx", ".do", ".action", ".phtml":
		return 60
	}
	return 35
}

func existingMiddlewareRoots(roots []middlewareRoot) []middlewareRoot {
	var out []middlewareRoot
	seen := map[[2]string]bool{}
	for _, root := range roots {
		key := [2]string{shared.PathKey(root.directory), root.mount}
		if seen[key] {
			continue
		}
		seen[key] = true
		fi, err := os.Stat(root.directory)
		if err == nil && fi.IsDir() {
			out = append(out, root)
		} else if err != nil && !os.IsNotExist(err) {
			// 不可验证的目录不能当作「磁盘无对应文件」。
			out = append(out, root)
		}
	}
	return out
}

func missingWebURI(uri string, roots []middlewareRoot) bool {
	applicable := false
	for _, root := range roots {
		rel := uri
		if root.mount != "" {
			if uri != root.mount && !strings.HasPrefix(uri, root.mount+"/") {
				continue
			}
			rel = strings.TrimPrefix(uri, root.mount)
		}
		applicable = true
		p := filepath.Join(root.directory, filepath.FromSlash(strings.TrimPrefix(rel, "/")))
		if _, err := os.Stat(p); err == nil || !os.IsNotExist(err) {
			return false
		}
	}
	return applicable
}
