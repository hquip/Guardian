package middleware

import (
	"guardian/collector/forensics"
	"guardian/model"
)

func DiscoverEvidence(scope model.SourceScope) forensics.MiddlewareEvidence {
	d := discoverMiddleware(defaultMiddlewareConfigs(), scope)
	out := forensics.MiddlewareEvidence{ConfigFiles: d.ConfigFiles, RoutingConfigs: d.routingConfigs,
		AccessLogs: d.accessLogs, ErrorLogs: d.errorLogs, TomcatLogs: d.tomcatLogs}
	for _, item := range auditMiddleware(d) {
		out.FindingConfigs = append(out.FindingConfigs, item.Location)
	}
	return out
}
