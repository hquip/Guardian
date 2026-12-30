package shared

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

var (
	cloudMetadataHosts       = regexp.MustCompile(`(?:^|[^a-z0-9_.-])(169\.254\.169\.254|100\.100\.100\.200|169\.254\.170\.2|metadata\.google\.internal)(?:$|[^a-z0-9_.-])`)
	cloudMetadataPaths       = regexp.MustCompile(`(?:^|[^a-z0-9_.-])(latest/meta-data|meta-data/ram/security-credentials|metadata/instance)(?:$|[^a-z0-9_.-])`)
	cloudMetadataHistoryPath = regexp.MustCompile(`(?:^|[^a-z0-9_.-])(security-credentials)(?:$|[^a-z0-9_.-])`)
)

func CloudMetadataIndicator(raw string, history bool) string {
	if !strings.ContainsAny(raw, "./%") && !history {
		return ""
	}
	if strings.Contains(raw, "%") {
		if decoded, err := url.PathUnescape(raw); err == nil {
			raw = decoded
		}
	}
	raw = strings.ToLower(raw)
	if strings.Contains(raw, "169.254.") || strings.Contains(raw, "100.100.") || strings.Contains(raw, "metadata.google.internal") {
		if match := cloudMetadataHosts.FindStringSubmatch(raw); match != nil {
			return match[1]
		}
	}
	if strings.Contains(raw, "meta-data") || strings.Contains(raw, "metadata/instance") {
		if match := cloudMetadataPaths.FindStringSubmatch(raw); match != nil {
			return "/" + match[1]
		}
	}
	if history && cloudMetadataHistoryPath.MatchString(raw) {
		return "security-credentials"
	}
	return ""
}

func RedactCloudMetadataCommand(cmd string) string {
	if metadata := CloudMetadataIndicator(cmd, true); metadata != "" {
		return "[已隐藏原命令] 云元数据端点: " + metadata
	}
	return cmd
}

func HiddenCommandMatcher(commands ...string) func(string) bool {
	if len(commands) == 0 {
		return nil
	}
	for i, command := range commands {
		commands[i] = strings.ToLower(command)
	}
	return func(indicator string) bool {
		_, ipErr := netip.ParseAddr(indicator)
		for _, command := range commands {
			if ipErr == nil && ContainsIP(command, indicator) || ipErr != nil && strings.Contains(command, indicator) {
				return true
			}
		}
		return false
	}
}
