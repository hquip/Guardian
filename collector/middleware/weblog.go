package middleware

import (
	"bufio"
	"compress/gzip"
	"container/list"
	"encoding/json"
	"hash/maphash"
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
	"guardian/rules"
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
	webURIMaxKeyBytes     = 16 << 20
	webLogMaxClients      = 8192
	webLogRiskReserve     = 2048
	webLogMaxPaths        = 200
)

// reAccess 解析 Apache/Nginx/Tomcat/Lighttpd 的 combined/common 日志：
// IP - - [time] "METHOD path PROTO" status size "referer" "user-agent"
var reAccess = regexp.MustCompile(`^(\S+) \S+ \S+ \[([^\]]*)\] "([A-Z]+) ([^"]*?) [^"]*" (\d{3}) \S+(?: "([^"]*)" "([^"]*)")?`)

// webHit 一行访问日志解析出的关键字段（跨格式统一）。
type webHit struct {
	ip, tm, path, status, ua, host, upstream, upstreamAddr string
	method, referer                                        string
	iis                                                    bool
}

func normalizeWebHost(value string) string {
	value = strings.TrimSpace(value)
	if strings.Contains(value, ":") {
		if host, _, err := net.SplitHostPort(value); err == nil {
			value = host
		}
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
	return webHit{ip: m[1], tm: m[2], method: m[3], path: m[4], status: m[5], referer: m[6], ua: m[7], host: host}, true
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
	method := get("request_method", "method", "cs-method")
	if req := get("request", "request_line"); req != "" {
		if parts := strings.Fields(req); len(parts) >= 2 {
			method = parts[0]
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
		upstream: get("upstream"), upstreamAddr: get("upstream_addr"), method: method,
		referer: get("http_referer", "referer", "referrer", "cs-referer")}, true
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
	var inline [32]string
	f := inline[:0]
	for field := range strings.FieldsSeq(line) {
		f = append(f, field)
	}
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
	return webHit{ip: ip, tm: tm, path: path, status: at("sc-status"), ua: ua, host: host, method: at("cs-method"), referer: at("cs(referer)"), iis: true}, true
}

// parseWebLine 支持 IIS W3C(需表头)、CLF·Combined、TongWeb 默认格式和 JSON。
func parseWebLine(line string, w3cIdx map[string]int) (webHit, bool) {
	if w3cIdx != nil {
		if h, ok := parseW3C(line, w3cIdx); ok {
			return h, true
		}
	}
	if h, ok := parseCLF(line); ok {
		return h, true
	}
	if len(line) >= 18 && line[0] >= '0' && line[0] <= '9' && line[17] == ' ' {
		if h, ok := parseTongWebAccess(line); ok {
			return h, true
		}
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
	hits            int
	bad4xx          int
	source          string
	ua              string
	lastTime        string
	firstPath       uint64
	paths           map[uint64]struct{}
	distinct        int
	evictable       *list.Element
	scanner         bool
	suspPath        string
	sampleTime      string
	sampleSource    string
	iisRequestTimes []int64
	suspKinds       map[string]bool
	sensitive       bool
	metadata        string
	oaRoute         oaRoute
	oaScore         int
	oaTime          string
	oaSource        string
}

type webLogClients struct {
	aggs      map[string]*webLogAgg
	evictable list.List
	probation [1 << 16]uint64
	seed      maphash.Seed
	limited   bool
}

func (c *webLogClients) get(ip, source string, risk, bad4xx bool) *webLogAgg {
	if a := c.aggs[ip]; a != nil {
		return a
	}
	var initialHits, initialBad4xx int
	if len(c.aggs) >= webLogMaxClients {
		c.limited = true
		const bad4xxBit uint64 = 1
		h := maphash.String(c.seed, ip)&^bad4xxBit | 2
		slot := &c.probation[(h>>2)%uint64(len(c.probation))]
		repeated := *slot&^bad4xxBit == h
		if !risk && !repeated {
			*slot = h
			if bad4xx {
				*slot |= bad4xxBit
			}
			return nil
		}
		if oldest := c.evictable.Front(); oldest != nil {
			delete(c.aggs, oldest.Value.(string))
			c.evictable.Remove(oldest)
		} else if !risk || len(c.aggs) >= webLogMaxClients+webLogRiskReserve {
			return nil
		}
		if repeated {
			initialHits = 1
			if *slot&bad4xxBit != 0 {
				initialBad4xx = 1
			}
			*slot = 0
		}
	}
	ip = retainWebLogField(ip)
	a := &webLogAgg{source: source, hits: initialHits, bad4xx: initialBad4xx}
	a.evictable = c.evictable.PushBack(ip)
	c.aggs[ip] = a
	return a
}

func retainWebLogField(s string) string {
	return strings.Clone(shared.Truncate(s, 1024))
}

func (a *webLogAgg) addPath(seed maphash.Seed, path string) {
	if a.distinct >= webLogMaxPaths {
		return
	}
	hash := maphash.String(seed, path)
	if a.distinct == 0 {
		a.firstPath = hash
		a.distinct = 1
	} else if a.firstPath != hash {
		if a.paths == nil {
			a.paths = make(map[uint64]struct{})
		}
		if _, seen := a.paths[hash]; !seen {
			a.paths[hash] = struct{}{}
			a.distinct++
		}
	}
}

func (a *webLogAgg) observeRequest(h webHit, source string) {
	var metadata string
	for _, target := range []string{h.path, h.host, h.upstreamAddr, h.upstream} {
		if metadata = shared.CloudMetadataIndicator(target, false); metadata != "" {
			break
		}
	}
	if metadata != "" {
		a.metadata = metadata
		a.suspPath = metadata
		a.sampleTime, a.sampleSource = h.tm, source
	} else {
		if h.ua != "" {
			a.ua = h.ua
		}
		if _, ok := shared.MatchAny(strings.ToLower(h.ua), scannerUA); ok {
			a.scanner = true
		}
	}
	lp := strings.ToLower(h.path)
	if hit, ok := shared.MatchAny(lp, suspiciousReqSigs); ok {
		if a.suspKinds == nil {
			a.suspKinds = map[string]bool{}
		}
		a.suspKinds[hit] = true
		if a.suspPath == "" {
			a.suspPath = h.path
			a.sampleTime, a.sampleSource = h.tm, source
		}
	}
	if _, ok := shared.MatchAny(lp, shared.SensitivePaths); ok {
		a.sensitive = true
		if a.suspPath == "" {
			a.suspPath = h.path
			a.sampleTime, a.sampleSource = h.tm, source
		}
	}
}

func (a *webLogAgg) addRequestRisk(r *shared.RiskAccumulator) {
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
}

func addWebDiskRisk(r *shared.RiskAccumulator, uri string) {
	r.Add(webDiskRisk(uri), "日志-磁盘交叉比对：URI 持续返回 200 但磁盘 Web 根目录无对应文件，疑似内存马（也可能是动态路由）")
}

func (a *webLogAgg) finding(ip, source string, risk shared.RiskAccumulator) model.WebLogItem {
	item := model.WebLogItem{
		Source: source, ClientIP: ip, Hits: a.hits, Bad4xx: a.bad4xx, Paths: a.distinct, UserAgent: a.ua,
		SamplePath: a.suspPath, SampleTime: a.sampleTime, SampleSource: a.sampleSource, LastTime: a.lastTime,
		IISRequestTimes: a.iisRequestTimes,
	}
	item.RiskLevel, item.RiskScore, item.RiskReasons = risk.Result()
	return item
}

// CollectWebAccessLog 解析 Web 访问日志，按来源 IP 聚合，识别扫描器 / 目录爆破 /
// 对 Webshell·敏感路径的访问 / SQL 注入·路径穿越特征，作为可疑来源上报。
func CollectWebAccessLog(days int) []model.WebLogItem {
	return CollectWebAccessLogObserved(days, nil)
}

func CollectWebAccessLogObserved(days int, observe rules.SigmaObserver) []model.WebLogItem {
	scope := shared.SourceFor(model.DimWebLog, PartAccessLog)
	d := discoverMiddleware(defaultMiddlewareConfigs(), model.SourceScope{})
	roots := d.roots
	for _, p := range WebRoots {
		if filepath.IsAbs(p) {
			roots = append(roots, middlewareRoot{directory: p})
		}
	}
	return collectWebAccessLog(days, shared.DedupPaths(d.accessLogs, weblogPaths()), roots, scope, d.AccessLogRoots, d.accessLogHosts, observe)
}

// ScanWebAccessLogs analyzes only the supplied access log files.
func ScanWebAccessLogs(days int, files []string) []model.WebLogItem {
	return collectWebAccessLog(days, files, nil, model.SourceScope{}, nil, nil)
}

func collectWebAccessLog(days int, files []string, roots []middlewareRoot, scope model.SourceScope, bindings map[string][]middlewareRoot, hosts map[string]map[string][]middlewareRoot, observers ...rules.SigmaObserver) []model.WebLogItem {
	// fallback 传 0：访问日志本身按时间滚动切割，默认解析全部而不设窗口。命令行 -days
	// 给了全局口径时才截断——那是用户明确要求的范围，不是这里替他缩小覆盖面。
	days = shared.EffectiveDays(days, 0)
	var cutoff time.Time
	if days > 0 { // 仅「近N天」时按时间截断；days<=0 解析全部
		cutoff = time.Now().AddDate(0, 0, -days)
	}
	files = selectWebLogFiles(files, weblogMaxFiles, time.Time{}, scope, "Web 访问日志文件列表")
	roots = existingMiddlewareRoots(roots)
	clients := webLogClients{aggs: make(map[string]*webLogAgg), seed: maphash.MakeSeed()}
	type anonymousAlert struct{ source, uri, reasons string }
	anonymous := map[anonymousAlert]int{}
	anonymousByScore := map[int]int{}
	var out []model.WebLogItem
	anonymousLimit := false
	recordAnonymous := func(a webLogAgg, source, uri string, risk shared.RiskAccumulator) {
		if risk.Score == 0 {
			return
		}
		key := anonymousAlert{source, retainWebLogField(uri), strings.Join(risk.Reasons, "\x00")}
		if idx, ok := anonymous[key]; ok {
			out[idx].Hits += a.hits
			out[idx].LastTime = a.lastTime
			return
		}
		if anonymousByScore[risk.Score] >= weblogMaxItems {
			anonymousLimit = true
			return
		}
		anonymousByScore[risk.Score]++
		anonymous[key] = len(out)
		out = append(out, a.finding("", source, risk))
	}
	type route struct{ log, host, uri string }
	type request struct {
		ip string
		route
	}
	type requestSample struct {
		time      string
		routeHits *int
		count     int
	}
	requests := map[request]*requestSample{}
	hits := map[route]*int{}
	fileRoots := map[string][]middlewareRoot{}
	hostRoots := map[string]map[string][]middlewareRoot{}
	uriLimit := false
	uriKeyBytes := 0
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
			if !ok || len(h.ip) > 1024 {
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
			for _, observe := range observers {
				if observe != nil {
					observe(h.sigmaEvent(fp, line))
				}
			}
			var metadata string
			for _, target := range []string{path, h.host, h.upstreamAddr, h.upstream} {
				if metadata = shared.CloudMetadataIndicator(target, false); metadata != "" {
					break
				}
			}
			if ip == "-" {
				ip = ""
			}
			if status == "200" && (len(fileRoots[fp]) > 0 || len(hostRoots[fp]) > 0) {
				if uri := webDiskURI(path); uri != "" {
					k := request{ip, route{fp, h.host, uri}}
					sample := requests[k]
					if sample == nil {
						keyBytes := len(ip) + len(h.host) + len(uri)
						if len(requests) < webURIMaxClients && uriKeyBytes+keyBytes <= webURIMaxKeyBytes {
							uriKeyBytes += keyBytes
							k = request{strings.Clone(ip), route{fp, strings.Clone(h.host), strings.Clone(uri)}}
							count := hits[k.route]
							if count == nil {
								count = new(int)
								hits[k.route] = count
							}
							sample = &requestSample{routeHits: count}
							requests[k] = sample
						} else {
							uriLimit = true
						}
					}
					if sample != nil {
						sample.time = retainWebLogField(tm)
						sample.count++
						if *sample.routeHits < 3 {
							(*sample.routeHits)++
						}
					}
				}
			}
			lp := strings.ToLower(path)
			hit, _ := shared.MatchAny(lp, suspiciousReqSigs)
			_, sensitive := shared.MatchAny(lp, shared.SensitivePaths)
			_, scanner := shared.MatchAny(strings.ToLower(ua), scannerUA)
			scanner = scanner && metadata == ""
			bad4xx := len(status) == 3 && status[0] == '4'
			if ip == "" {
				h.path, h.ua, h.tm = retainWebLogField(path), retainWebLogField(ua), retainWebLogField(tm)
				a := webLogAgg{hits: 1, lastTime: h.tm}
				a.observeRequest(h, fp)
				var risk shared.RiskAccumulator
				a.addRequestRisk(&risk)
				recordAnonymous(a, fp, path, risk)
				continue
			}
			oaMatch, oaScore := matchOAAccess(path, status, "")
			a := clients.get(ip, fp, scanner || hit != "" || sensitive || metadata != "" || oaScore > 0, bad4xx)
			if a == nil {
				continue
			}
			a.hits++
			a.lastTime = retainWebLogField(tm)
			a.addPath(clients.seed, path)
			if metadata != "" {
				a.metadata = retainWebLogField(metadata)
				a.suspPath = a.metadata
				a.sampleTime, a.sampleSource = a.lastTime, fp
				a.iisRequestTimes = nil
			}
			if ua != "" && metadata == "" && (scanner || !a.scanner) {
				a.ua = retainWebLogField(ua)
			}
			if bad4xx {
				a.bad4xx++
			}
			if scanner {
				a.scanner = true
			}
			if hit != "" {
				if a.suspKinds == nil {
					a.suspKinds = make(map[string]bool)
				}
				a.suspKinds[hit] = true
				if a.suspPath == "" {
					a.suspPath = retainWebLogField(path)
					a.sampleTime, a.sampleSource = a.lastTime, fp
				}
			}
			if sensitive {
				a.sensitive = true
				if a.suspPath == "" {
					a.suspPath = retainWebLogField(path)
					a.sampleTime, a.sampleSource = a.lastTime, fp
				}
			}
			if h.iis && len(status) == 3 && status[0] == '2' && a.suspPath == path && a.sampleSource == fp {
				if stamp, err := time.Parse("2006-01-02 15:04:05", tm); err == nil {
					const maxIISRequestTimes = 16
					t := stamp.Unix()
					if n := len(a.iisRequestTimes); n == 0 || a.iisRequestTimes[n-1] != t {
						if n == maxIISRequestTimes {
							scope.HitLimit(fp+" (IIS 请求关联样本)", n, "同一访问样本的 IIS 请求时间达到关联上限")
							copy(a.iisRequestTimes, a.iisRequestTimes[1:])
							a.iisRequestTimes = a.iisRequestTimes[:n-1]
						}
						a.iisRequestTimes = append(a.iisRequestTimes, t)
					}
				}
			}
			if oaScore > a.oaScore {
				a.oaRoute, a.oaScore = oaMatch, oaScore
				a.oaTime, a.oaSource = a.lastTime, fp
			}
			if a.evictable != nil && (a.bad4xx >= 20 || a.distinct >= webLogMaxPaths || a.scanner || a.suspKinds != nil || a.sensitive || a.metadata != "" || a.oaScore > 0) {
				clients.evictable.Remove(a.evictable)
				a.evictable = nil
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
		if *n >= 3 && missingWebURI(key.uri, bound) {
			missing[key] = true
		}
	}
	samples := map[string]route{}
	for req, sample := range requests {
		if !missing[req.route] {
			continue
		}
		if req.ip == "" {
			var risk shared.RiskAccumulator
			addWebDiskRisk(&risk, req.uri)
			recordAnonymous(webLogAgg{hits: sample.count, suspPath: req.uri, lastTime: sample.time, sampleTime: sample.time, sampleSource: req.log}, req.log, req.uri, risk)
			continue
		}
		picked := samples[req.ip]
		if picked.uri == "" || webDiskRisk(req.uri) > webDiskRisk(picked.uri) ||
			(webDiskRisk(req.uri) == webDiskRisk(picked.uri) && (req.uri < picked.uri || req.uri == picked.uri &&
				(req.log < picked.log || req.log == picked.log && req.host < picked.host))) {
			a := clients.get(req.ip, req.log, true, false)
			if a == nil {
				continue
			}
			if a.evictable != nil {
				clients.evictable.Remove(a.evictable)
				a.evictable = nil
			}
			samples[req.ip] = req.route
			a.suspPath, a.lastTime, a.source = req.uri, sample.time, req.log
			a.sampleTime, a.sampleSource = sample.time, req.log
			a.iisRequestTimes = nil
		}
	}
	if clients.limited {
		scope.HitLimit(PartAccessLog, len(clients.aggs), "访问日志来源聚合达到上限，部分来源的计数或明细未保留")
	}

	for ip, a := range clients.aggs {
		var r shared.RiskAccumulator
		if uri := samples[ip].uri; uri != "" {
			addWebDiskRisk(&r, uri)
		}
		a.addRequestRisk(&r)
		if a.oaScore > 0 {
			r.Add(a.oaScore, "请求涉及 "+a.oaRoute.product+" 敏感端点（不代表入侵成功）: "+a.oaRoute.path)
			if samples[ip].uri == "" && a.metadata == "" && (a.suspPath == "" || a.oaScore >= shared.RiskHighMin) {
				a.suspPath, a.sampleTime, a.sampleSource = a.oaRoute.path, a.oaTime, a.oaSource
				a.iisRequestTimes = nil
			}
		}
		switch {
		case a.bad4xx >= 50:
			r.Add(40, "大量 4xx 响应("+shared.Itoa(a.bad4xx)+")，疑似目录爆破/探测")
		case a.bad4xx >= 20:
			r.Add(20, shared.Itoa(a.bad4xx)+" 个 4xx 响应，疑似探测")
		}
		if a.distinct >= webLogMaxPaths {
			r.Add(30, "访问至少 "+shared.Itoa(webLogMaxPaths)+" 个不同路径，疑似目录扫描")
		}
		if r.Score == 0 {
			continue // 只上报可疑来源
		}
		if shared.IsPublicIP(ip) {
			r.Add(10, "来源为公网 IP")
		}
		out = append(out, a.finding(ip, a.source, r))
	}

	less := func(a, b model.WebLogItem) bool {
		if a.RiskScore != b.RiskScore {
			return a.RiskScore > b.RiskScore
		}
		if (a.ClientIP == "") != (b.ClientIP == "") {
			return a.ClientIP != ""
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
	if len(out) > weblogMaxItems || anonymousLimit {
		scope.HitLimit(PartAccessLog, weblogMaxItems, "风险条目达到上报上限")
		out = out[:min(len(out), weblogMaxItems)]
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

func (h webHit) sigmaEvent(source, line string) rules.SigmaEvent {
	stem, query, _ := strings.Cut(h.path, "?")
	fields := map[string]string{}
	for key, value := range map[string]string{
		"c-ip": h.ip, "src_ip": h.ip, "sourceip": h.ip, "cs-uri": h.path, "url": h.path,
		"cs-uri-stem": stem, "cs-uri-query": query, "sc-status": h.status, "status": h.status,
		"cs-user-agent": h.ua, "cs(user-agent)": h.ua, "useragent": h.ua, "cs-host": h.host,
		"cs-method": h.method, "cs-referer": h.referer, "cs(referer)": h.referer,
	} {
		if value != "" && value != "-" {
			fields[key] = value
		}
	}
	return rules.SigmaEvent{Stream: rules.SigmaWeb, Channel: source, Time: h.tm, Message: line, Fields: fields}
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
