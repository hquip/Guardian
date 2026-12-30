package collector

import (
	"guardian/collector/forensics"
	"guardian/collector/middleware"
)

func CollectEvidence(outPath string) (string, error) {
	return forensics.CollectEvidence(outPath, middleware.DiscoverEvidence)
}
