package collector

import (
	"net/url"
	"regexp"
	"strings"
)

var (
	cloudMetadataHosts       = regexp.MustCompile(`(?:^|[^a-z0-9_.-])(169\.254\.169\.254|100\.100\.100\.200|169\.254\.170\.2|metadata\.google\.internal)(?:$|[^a-z0-9_.-])`)
	cloudMetadataPaths       = regexp.MustCompile(`(?:^|[^a-z0-9_.-])(latest/meta-data|meta-data/ram/security-credentials|metadata/instance)(?:$|[^a-z0-9_.-])`)
	cloudMetadataHistoryPath = regexp.MustCompile(`(?:^|[^a-z0-9_.-])(security-credentials)(?:$|[^a-z0-9_.-])`)
)

func cloudMetadataIndicator(raw string, history bool) string {
	if !strings.ContainsAny(raw, "./%") && !history {
		return ""
	}
	if strings.Contains(raw, "%") {
		if decoded, err := url.PathUnescape(raw); err == nil {
			raw = decoded
		}
	}
	raw = strings.ToLower(raw)
	if match := cloudMetadataHosts.FindStringSubmatch(raw); match != nil {
		return match[1]
	}
	if match := cloudMetadataPaths.FindStringSubmatch(raw); match != nil {
		return "/" + match[1]
	}
	if history && cloudMetadataHistoryPath.MatchString(raw) {
		return "security-credentials"
	}
	return ""
}

func redactCloudMetadataCommand(cmd string) string {
	if metadata := cloudMetadataIndicator(cmd, true); metadata != "" {
		return "[已隐藏原命令] 云元数据端点: " + metadata
	}
	return cmd
}
