package collector

import "guardian/collector/forensics"

func CollectEvidence(outPath string) (string, error) {
	return forensics.CollectEvidence(outPath, func(scope SourceScope) forensics.MiddlewareEvidence {
		return middlewareEvidence(discoverMiddleware(defaultMiddlewareConfigs(), scope))
	})
}

func middlewareEvidence(d middlewareDiscovery) forensics.MiddlewareEvidence {
	out := forensics.MiddlewareEvidence{ConfigFiles: d.ConfigFiles, RoutingConfigs: d.routingConfigs,
		AccessLogs: d.accessLogs, ErrorLogs: d.errorLogs, TomcatLogs: d.tomcatLogs}
	for _, item := range auditMiddleware(d) {
		out.FindingConfigs = append(out.FindingConfigs, item.Location)
	}
	return out
}
