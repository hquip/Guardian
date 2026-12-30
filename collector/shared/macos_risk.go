package shared

import (
	"path"
	"regexp"
	"strings"
)

var macShellPattern = regexp.MustCompile("(?i)(\\b(curl|wget)\\b[^|;\\n]*\\|[[:space:]]*(/[^[:space:]]*/)?(ba|z|da)?sh\\b|/dev/(tcp|udp)/|\\b(nc|ncat|netcat)\\b[^;\\n]*[[:space:]]-e[[:space:]]|\\bbase64[[:space:]]+(-d|--decode)\\b|\\bosascript\\b)")
var macPathPattern = regexp.MustCompile("[^[:space:]\x22';&|<>:=()]+")

const MacRiskyPathReason = "命令引用临时、共享或隐藏路径"

func MacUserTempPath(p string) bool {
	p = strings.ToLower(path.Clean(p))
	p = strings.TrimPrefix(strings.TrimPrefix(p, "/system/volumes/data/"), "/")
	p = strings.TrimPrefix(p, "private/")
	rest, ok := strings.CutPrefix(p, "var/folders/")
	parts := strings.SplitN(rest, "/", 4)
	return ok && len(parts) >= 3 && parts[2] == "t"
}

func MacRiskyExecutionPath(p string) bool {
	if MacUserTempPath(p) {
		return true
	}
	p = path.Clean(p)
	p = strings.TrimPrefix(p, "/System/Volumes/Data")
	for _, root := range []string{"/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/Users/Shared"} {
		if strings.HasPrefix(p, root+"/") {
			return true
		}
	}
	for _, part := range strings.Split(p, "/") {
		if strings.HasPrefix(part, ".") && part != "." && part != ".." {
			return true
		}
	}
	return false
}

func MacSuspiciousCommand(cmd string) string {
	if strings.Contains(cmd, "DYLD_INSERT_LIBRARIES") {
		return "DYLD_INSERT_LIBRARIES 动态库注入"
	}
	if macShellPattern.MatchString(cmd) {
		return "可疑脚本执行、下载执行或反连命令"
	}
	for _, p := range macPathPattern.FindAllString(cmd, -1) {
		if (strings.Contains(p, "/") && MacRiskyExecutionPath(p)) || strings.HasPrefix(p, "~/.") {
			return MacRiskyPathReason
		}
	}
	return ""
}
