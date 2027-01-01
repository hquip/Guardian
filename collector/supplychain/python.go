package supplychain

import (
	"errors"
	"net"
	"path/filepath"
	"regexp"
	"strings"

	"guardian/collector/shared"
)

const (
	maxRequirementDepth    = 8
	maxRequirementIncludes = 4096
)

var (
	pythonStartupSignal = regexp.MustCompile(`(?i)\b(?:os\s*\.\s*system|subprocess|urllib|requests|http\s*\.\s*client|socket|base64|curl|wget|powershell)\b|\b(?:exec|eval|compile)\s*\(|/dev/tcp/`)
	pipOption           = regexp.MustCompile(`(?i)(?:^|[ \t])(--(?:index-url|extra-index-url|find-links|trusted-host)|-[if])(?:[ \t]*=[ \t]*|[ \t]+)("[^"]*"|'[^']*'|[^ \t]+)`)
	pipInclude          = regexp.MustCompile(`^(?:--(?:requirement|constraint)(?:[ \t]*=[ \t]*|[ \t]+)|-[rc][ \t]*)(?:"([^"]+)"|'([^']+)'|([^ \t]+))(?:[ \t]|$)`)
	ignoreLine          = regexp.MustCompile(`(?m)^\s*#[^\n]*`)
)

func (a *audit) pythonCode(path string, kind artifactKind, text string) {
	if kind == pythonPTH {
		for line := range strings.SplitSeq(text, "\n") {
			if (strings.HasPrefix(line, "import ") || strings.HasPrefix(line, "import\t")) && pythonStartupSignal.MatchString(line) {
				a.finding(path, "Python .pth 启动代码", shared.RiskHighMin, "启动路径中的 import 行包含网络、进程或动态执行操作")
				return
			}
		}
		return
	}
	text = ignoreLine.ReplaceAllString(text, "")
	if score, reason := scriptRisk(text, false); score > 0 {
		name := "Python 安装脚本"
		if kind == pythonStartup {
			name = "Python 启动脚本"
		}
		a.finding(path, name, score, reason)
	} else if kind == pythonStartup && pythonStartupSignal.MatchString(text) {
		a.finding(path, "Python 启动脚本", shared.RiskMediumMin, "启动脚本包含网络、进程或动态执行操作，需复核")
	}
}

func (a *audit) pipConfig(path string, kind artifactKind, text string, depth int) error {
	text = strings.NewReplacer("\\\r\n", "", "\\\n", "").Replace(text)
	configKey := ""
	var insecure, trustIP bool
	check := func(key, value string) error {
		if key == "trusted-host" {
			for host := range strings.FieldsSeq(value) {
				if h, _, err := net.SplitHostPort(host); err == nil {
					host = h
				}
				if rawIP(strings.Trim(host, "[]")) {
					trustIP = true
				}
			}
			return nil
		}
		for _, endpoint := range remoteToken.FindAllString(value, -1) {
			u, err := analyzeEndpoint(endpoint)
			if err != nil {
				return err
			}
			insecure = insecure || u != nil && unsafeEndpoint(u)
		}
		return nil
	}
	defer func() {
		if insecure {
			a.finding(path, "pip 依赖来源", shared.RiskHighMin, "包索引、下载位置或直接依赖使用明文 HTTP 或 IP 地址")
		}
		if trustIP {
			a.finding(path, "pip trusted-host", shared.RiskHighMin, "允许绕过 IP 地址主机的 TLS 校验")
		}
	}()
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimRight(line, "\r")
		value := configLine(line)
		if value == "" || strings.HasPrefix(value, "#") || strings.HasPrefix(value, ";") {
			continue
		}
		if kind == requirements {
			if include := pipInclude.FindStringSubmatch(value); include != nil {
				target := strings.Join(include[1:], "")
				scheme, _, isURL := strings.Cut(target, "://")
				if isURL {
					if strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https") {
						if err := check("", target); err != nil {
							return err
						}
					}
				} else {
					if !filepath.IsAbs(target) {
						target = filepath.Join(filepath.Dir(path), target)
					}
					a.inspectAtDepth(target, requirements, depth+1)
				}
				continue
			}
			options := pipOption.FindAllStringSubmatch(value, -1)
			for _, option := range options {
				if err := check(strings.TrimPrefix(strings.ToLower(option[1]), "--"), configValue(option[2])); err != nil {
					return err
				}
			}
			if len(options) == 0 {
				if err := check("", value); err != nil {
					return err
				}
			}
			continue
		}
		if strings.HasPrefix(value, "[") {
			if !strings.HasSuffix(value, "]") {
				return errors.New("invalid pip config section")
			}
			configKey = ""
			continue
		}
		key, setting, ok := strings.Cut(value, "=")
		if colon := strings.IndexByte(value, ':'); colon >= 0 && (!ok || colon < len(key)) {
			key, setting, ok = value[:colon], value[colon+1:], true
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if ok && (key == "index-url" || key == "extra-index-url" || key == "find-links" || key == "trusted-host") {
			configKey = key
			value = configValue(setting)
		} else if strings.TrimLeft(line, " \t") == line || configKey == "" {
			configKey = ""
			continue
		}
		if err := check(configKey, value); err != nil {
			return err
		}
	}
	return nil
}
