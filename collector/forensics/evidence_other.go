//go:build !linux && !windows && !darwin

package forensics

import (
	"errors"
	"guardian/collector/shared"
	"guardian/model"
)

// CollectEvidence 在本平台无实现。Linux、Windows 与 macOS 上均可用。
func CollectEvidence(outPath string, _ func() model.HostInfo, _ func(model.SourceScope) MiddlewareEvidence) (string, error) {
	return "", errors.New(shared.UnsupportedOnThisPlatform("证据采集"))
}
