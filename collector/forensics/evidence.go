package forensics

type MiddlewareEvidence struct {
	FindingConfigs, ConfigFiles, RoutingConfigs []string
	AccessLogs, ErrorLogs, TomcatLogs           []string
}
