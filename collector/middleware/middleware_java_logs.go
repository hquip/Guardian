package middleware

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func scanJavaMiddlewareLogs(days int, scope model.SourceScope) []model.EventLogItem {
	var cutoff time.Time
	if days = shared.EffectiveDays(days, 0); days > 0 {
		cutoff = time.Now().AddDate(0, 0, -days)
	}
	return collectJavaMiddlewareLogs(discoverJavaMiddleware(scope), cutoff, scope)
}

func collectJavaMiddlewareLogs(roots []javaMiddlewareRoot, cutoff time.Time, scope model.SourceScope) []model.EventLogItem {
	files := map[string][]string{}
	for _, root := range roots {
		add := func(dir string, match func(string) bool) {
			var n int
			if javaMiddlewareDir(scope, dir, func(entry os.DirEntry) {
				if match(strings.ToLower(entry.Name())) {
					files[root.kind] = append(files[root.kind], filepath.Join(dir, entry.Name()))
					n++
				}
			}) && n == 0 {
				scope.NotFound(dir, "未发现该中间件的服务或访问日志")
			}
		}
		switch root.kind {
		case javaWildFly:
			add(filepath.Join(root.dir, "log"), func(name string) bool {
				return javaLogNamed(name, "server.log") || strings.Contains(name, "access") && strings.Contains(name, ".log")
			})
		case javaWebLogic:
			javaMiddlewareSubdirs(scope, filepath.Join(root.dir, "servers"), func(server string) {
				add(filepath.Join(server, "logs"), func(name string) bool { return strings.Contains(name, ".log") })
			})
		case javaWebSphere:
			javaMiddlewareSubdirs(scope, filepath.Join(root.dir, "logs"), func(server string) {
				add(server, func(name string) bool {
					return javaLogNamed(name, "systemout.log") || javaLogNamed(name, "http_access.log") ||
						strings.HasPrefix(name, "systemout_") && strings.Contains(name, ".log")
				})
			})
		}
	}
	var out []model.EventLogItem
	for _, kind := range []string{javaWildFly, javaWebLogic, javaWebSphere} {
		if len(files[kind]) == 0 {
			continue
		}
		out = append(out, scanLogSignatures(logScanSpec{
			Paths: files[kind], Channel: kind, Category: "中间件管理端点攻击痕迹",
			BaseScore: 65, BaseReason: "疑似针对中间件管理端点的尝试，不能据此确认失陷: ",
			PerFile: 30, Total: 120, MaxFiles: 40, Cutoff: cutoff, Scope: scope,
			Match: func(line string) (string, bool) { return javaMiddlewareLogHit(kind, line) },
		})...)
	}
	return out
}

func javaLogNamed(name, base string) bool {
	return name == base || strings.HasPrefix(name, base+".")
}

var javaHTTPPath = regexp.MustCompile(`(?i)\b(?:get|post|head|put|delete|options|patch)\s+(\S+)`)
var javaBracketTime = regexp.MustCompile(`\[([^\]]+)\]`)
var webSphereMillis = regexp.MustCompile(`(\d\d:\d\d:\d\d):(\d{1,9})\b`)

func javaMiddlewareLogTime(line string) time.Time {
	if strings.HasPrefix(line, "####<") {
		if stamp, _, ok := strings.Cut(strings.TrimPrefix(line, "####<"), ">"); ok {
			line = stamp
		}
	}
	if t := webServerLogTime(line); !t.IsZero() {
		return t
	}
	for _, match := range javaBracketTime.FindAllStringSubmatch(line, 3) {
		if t := webServerLogTime(match[1]); !t.IsZero() {
			return t
		}
		stamp := webSphereMillis.ReplaceAllString(match[1], "${1}.${2}")
		if t, err := time.ParseInLocation("1/2/06 15:04:05 MST", stamp, time.Local); err == nil {
			return t
		}
	}
	return time.Time{}
}

func javaMiddlewareLogHit(kind, line string) (string, bool) {
	var request string
	if match := javaHTTPPath.FindStringSubmatch(line); match != nil {
		request, _, _ = strings.Cut(strings.ToLower(match[1]), "?")
	}
	text := strings.ToLower(line)
	target := request
	if target == "" {
		target = text
	}
	var patterns []string
	switch kind {
	case javaWildFly:
		patterns = []string{"/jmx-console", "/invoker/jmxinvokerservlet", "/invoker/ejbinvokerservlet", "/web-console"}
	case javaWebLogic:
		patterns = []string{"/_async", "/wls-wsat", "/bea_wls_internal"}
		for _, prefix := range []string{"/console/css/", "/console/images/"} {
			for _, traversal := range []string{"%252e%252e%252f", "%2e%2e%2f", "../"} {
				if strings.Contains(target, prefix+traversal) {
					return prefix + "（路径穿越）", true
				}
			}
		}
	case javaWebSphere:
		admin := strings.Contains(target, "/ibm/console") || strings.Contains(target, "/soapconnector") ||
			strings.Contains(target, "/admin/") || strings.Contains(target, "/ibm/ws/management") ||
			request == "" && strings.Contains(text, "soapconnector")
		if !admin {
			return "", false
		}
		if decoded, err := url.PathUnescape(text); err == nil {
			text = decoded
		}
		for _, marker := range []string{"../", "..%2f", "java.io.invalidclassexception", "deserialization", "ysoserial", "java.lang.runtime", "${jndi:"} {
			if strings.Contains(text, marker) {
				return "SOAP/管理端点：" + marker, true
			}
		}
	}
	for _, pattern := range patterns {
		for _, suffix := range []string{"/", " ", "\"", "'", "?", ";", ")", "]"} {
			if strings.Contains(target, pattern+suffix) {
				return pattern, true
			}
		}
		if strings.HasSuffix(target, pattern) {
			return pattern, true
		}
	}
	return "", false
}
