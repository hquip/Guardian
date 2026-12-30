//go:build !linux

package scan

import (
	"guardian/collector/forensics"
	"guardian/collector/host"
)

func CollectEvidence(outPath string) (string, error) {
	return forensics.CollectEvidence(outPath, host.CollectHost, nil)
}
