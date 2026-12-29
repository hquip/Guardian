package collector

import (
	"regexp"
	"strings"
)

var (
	sysVShellPipe = regexp.MustCompile(`(^|[^|])\|[ \t]*(/(usr/)?bin/)?(sh|bash|dash)([ \t;|&)]|$)`)
	sysVCaseLabel = regexp.MustCompile(`^\(?[[:alnum:]_.*?+!-]+([ \t]*\|[ \t]*[[:alnum:]_.*?+!-]+)*[ \t]*\)[ \t]*`)
	sysVPathExec  = regexp.MustCompile(`(^|[;&|(\x60]|\b(then|do|else|exec|command|env)\s+)[ \t]*(['"]?(/(usr/)?bin/)?(ba|da)?sh[ \t]+(-[^ \t]+[ \t]+)*|[.][ \t]+|source[ \t]+)?['"]?(/(?:tmp|var/tmp|dev/shm|run/shm|home|root|run/user)/)[^ \t;"'|&)]+`)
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
	tempExec, userExec := false, false
	for _, line := range code {
		line = sysVCaseLabel.ReplaceAllString(line, "")
		for _, match := range sysVPathExec.FindAllStringSubmatch(line, -1) {
			switch match[len(match)-1] {
			case "/home/", "/root/", "/run/user/":
				userExec = true
			default:
				tempExec = true
			}
		}
	}
	if tempExec {
		r.add(40, "从临时目录启动")
	}
	if userExec {
		r.add(40, "从用户目录启动")
	}
	if strings.Contains(script, "ld_preload=") {
		r.add(45, "配置 LD_PRELOAD")
	}
	return r
}
