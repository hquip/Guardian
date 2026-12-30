package scan

import (
	"guardian/collector/forensics"
	"guardian/collector/host"
	"guardian/collector/middleware"
)

func CollectEvidence(outPath string) (string, error) {
	return forensics.CollectEvidence(outPath, host.CollectHost, middleware.DiscoverEvidence)
}
