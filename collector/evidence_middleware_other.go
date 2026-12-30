//go:build !linux

package collector

import "guardian/collector/forensics"

func CollectEvidence(outPath string) (string, error) {
	return forensics.CollectEvidence(outPath, nil)
}
