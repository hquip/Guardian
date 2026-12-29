package collector

import (
	"regexp"
	"strings"
)

var (
	sysVShellPipe = regexp.MustCompile(`(^|[^|])\|[ \t]*(/(usr/)?bin/)?(sh|bash|dash)([ \t;|&)]|$)`)
	sysVTempExec  = regexp.MustCompile(`(^|[;&|(\x60]|\b(then|do|else|exec|command|env)\s+)[ \t]*(['"]?(/(usr/)?bin/)?(ba|da)?sh[ \t]+(-[^ \t]+[ \t]+)*|[.][ \t]+|source[ \t]+)?['"]?/(tmp|var/tmp|dev/shm|run/shm)/[^ \t;"'|&)]+`)
)

func sysVScriptRisk(body string) riskAccumulator {
	var r riskAccumulator
	var code []string
	for _, raw := range strings.Split(strings.ReplaceAll(body, "\\\n", " "), "\n") {
		line := strings.TrimSpace(raw)
		if line != "" && !strings.HasPrefix(line, "#") {
			code = append(code, line)
		}
	}
	script := strings.ToLower(strings.Join(code, "\n"))
	if hit, ok := matchAny(script, minerNames); ok {
		r.add(75, "命中挖矿/恶意家族特征: "+hit)
	}
	for _, sig := range suspiciousCmd {
		switch sig {
		case "|sh", "| sh", "|bash", "| bash", "/tmp/.":
			continue
		}
		if strings.Contains(script, sig) {
			r.add(50, "含高危执行特征: "+strings.TrimSpace(sig))
			break
		}
	}
	for _, line := range code {
		if sysVShellPipe.MatchString(line) {
			r.add(30, "将命令输出交给 shell 执行")
			break
		}
	}
	for _, line := range code {
		if sysVTempExec.MatchString(line) {
			r.add(40, "从临时目录启动")
			break
		}
	}
	if strings.Contains(script, "ld_preload=") {
		r.add(45, "配置 LD_PRELOAD")
	}
	return r
}
