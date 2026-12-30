package supplychain

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"guardian/collector/shared"
)

func (a *audit) analyze(path string, kind artifactKind, data []byte, depth int) error {
	text := strings.TrimPrefix(string(data), "\ufeff")
	switch kind {
	case npmManifest:
		return a.npmManifest(path, text)
	case npmScript:
		if score, reason := scriptRisk(text, true); score > 0 {
			a.finding(path, "npm 生命周期脚本", score, reason)
		}
	case npmJSONLock, yarnLock, pnpmLock:
		return a.npmLock(path, kind, text)
	case npmConfig:
		return a.npmConfig(path, text)
	case pythonPTH, pythonStartup, pythonBuild:
		a.pythonCode(path, kind, text)
	case requirements, pipConfig:
		return a.pipConfig(path, kind, text, depth)
	case mavenPOM, mavenSettings:
		return a.mavenXML(path, kind, text)
	case mavenJVM:
		a.mavenJVM(path, text)
	}
	return nil
}

var (
	downloader    = regexp.MustCompile(`(?i)(?:\b(?:curl|wget|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile|urlretrieve)\b|\b(?:https?|urllib(?:\.request)?|requests|httpx)\s*\.\s*(?:urlopen|get)\s*\()`)
	shellPipe     = regexp.MustCompile(`(?i)\|\s*(?:(?:sudo\s+)?(?:[\w./\\-]+[/\\])?(?:bash|zsh|dash|ksh|sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|iex|invoke-expression)|\$shell)\b`)
	runProgram    = regexp.MustCompile(`(?i)(?:\b(?:bash|zsh|sh|cmd(?:\.exe)?|start-process)\s+|(?:[;&\n]|&&)\s*\./[\w./-]+|\b(?:os\s*\.\s*system|subprocess\s*\.\s*(?:run|popen|call|check_call|check_output)|runtime\.getruntime\(\)\.exec)\b|\.execute\s*\()`)
	powershell    = regexp.MustCompile(`(?i)\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n|;&]{0,200}\s-(?:e|ec|enc|encodedcommand)\b|\b(?:iex|invoke-expression)\s*[ (]`)
	reverseShell  = regexp.MustCompile(`(?i)/dev/tcp/|\b(?:nc|ncat|netcat)(?:\.exe)?\s+[^\n|;&]{0,160}-(?:e|c)(?:\s|=)|\b(?:ba|z|da|k)?sh\s+-[a-z]*i(?:\s|$)`)
	credentials   = regexp.MustCompile(`(?i)\.(?:ssh|aws|npmrc)(?:[/\\]|['"\x60\s]|$)|\b(?:aws_secret_access_key|npm_token)\b`)
	environment   = regexp.MustCompile(`(?i)\bprocess\s*(?:\.\s*env\b|\[\s*["']env["'])|\bos\s*\.\s*(?:environ|getenv)\b`)
	networkSend   = regexp.MustCompile(`(?i)(?:\b(?:curl|wget|invoke-webrequest|invoke-restmethod)\b|\b(?:fetch|sendall|connect)\s*\(|\b(?:https?|requests|httpx|axios)\s*\.\s*(?:get|post|put|request)\s*\(|\bnew\s+(?:java\.net\.)?(?:url|socket)\s*\()`)
	upload        = regexp.MustCompile(`(?i)\b(?:https?|requests|httpx|axios)\s*\.\s*(?:post|put)\s*\(|\b(?:sendall|sendto)\s*\(|\bmethod\s*:\s*["'](?:post|put|patch)["']|\b(?:curl|wget)\b[^\r\n|;]{0,300}(?:--data\b|--json\b|--upload-file\b|-d\s|--post-(?:data|file)\b)`)
	envInTransfer = regexp.MustCompile(`(?i)(?:\b(?:fetch|sendall|sendto)|\b(?:https?|requests|httpx|axios)\s*\.\s*(?:get|request))\s*\([^\r\n;]{0,250}(?:\bprocess\s*(?:\.\s*env\b|\[\s*["']env["'])|\bos\s*\.\s*(?:environ|getenv)\b)`)
	decoder       = regexp.MustCompile(`(?i)\b(?:base64|b64decode|atob|decodebase64|frombase64string)\b`)
	dynamicExec   = regexp.MustCompile(`(?:\b(?:exec|eval|Function|compile)\s*\(|\.execute\s*\(|\b(?:invoke-expression|iex)\b)`)
	jsObfuscation = regexp.MustCompile(`\b(?:Function|atob)\s*\(`)
)

func scriptRisk(script string, javascript bool) (int, string) {
	switch {
	case reverseShell.MatchString(script):
		return shared.RiskHighMin, "脚本包含反向 shell 特征"
	case powershell.MatchString(script):
		return shared.RiskHighMin, "脚本包含 PowerShell 编码或动态执行"
	case downloader.MatchString(script) && (shellPipe.MatchString(script) || runProgram.MatchString(script)):
		return shared.RiskHighMin, "脚本同时包含下载与程序执行"
	case downloader.MatchString(script) && dynamicExec.MatchString(script):
		return shared.RiskHighMin, "脚本同时包含下载与动态执行"
	case credentials.MatchString(script) && networkSend.MatchString(script),
		environment.MatchString(script) && upload.MatchString(script),
		envInTransfer.MatchString(script):
		return shared.RiskHighMin, "脚本同时访问凭据或环境变量并发起网络请求"
	case decoder.MatchString(script) && dynamicExec.MatchString(script):
		return shared.RiskHighMin, "脚本同时包含编码解码与动态执行"
	case javascript && jsObfuscation.MatchString(script):
		return shared.RiskMediumMin, "脚本包含 JavaScript 动态构造或解码，需复核"
	default:
		return 0, ""
	}
}

var remoteToken = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s'"<>\x60]*`)
var endpointPlaceholder = regexp.MustCompile(`\$(?:\{|\(|[a-zA-Z_])`)

func rawIP(host string) bool {
	return net.ParseIP(strings.TrimSuffix(strings.SplitN(host, "%", 2)[0], ".")) != nil
}

func unsafeEndpoint(u *url.URL) bool {
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	return rawIP(host) || ((u.Scheme == "http" || strings.HasSuffix(u.Scheme, "+http")) &&
		host != "localhost" && !strings.HasSuffix(host, ".localhost"))
}

func configLine(value string) string {
	value = strings.TrimSpace(value)
	for i := 1; i < len(value); i++ {
		if (value[i] == '#' || value[i] == ';') && (value[i-1] == ' ' || value[i-1] == '\t') {
			value = value[:i]
			break
		}
	}
	return strings.TrimSpace(value)
}

func configValue(value string) string {
	return strings.Trim(configLine(value), `"'`)
}

func analyzeEndpoint(value string) (*url.URL, error) {
	raw := remoteToken.FindString(value)
	if raw == "" {
		return nil, nil
	}
	_, host, _ := strings.Cut(raw, "://")
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	if i := strings.LastIndexByte(host, '@'); i >= 0 {
		host = host[i+1:]
	}
	if endpointPlaceholder.MatchString(host) {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(u.Scheme) {
	case "file", "link", "workspace":
		return nil, nil
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("invalid endpoint")
	}
	return u, nil
}
