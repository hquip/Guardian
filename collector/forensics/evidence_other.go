//go:build !linux && !windows

package forensics

import (
	"errors"
	"guardian/collector/shared"
	"guardian/model"
)

// CollectEvidence 在本平台无实现。Linux 与 Windows 上均可用。
func CollectEvidence(outPath string, _ func() model.HostInfo, _ func(model.SourceScope) MiddlewareEvidence) (string, error) {
	return "", errors.New(shared.UnsupportedOnThisPlatform("证据采集"))
}
