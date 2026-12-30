//go:build !linux && !windows

package forensics

import (
	"guardian/model"
)

func discoverPlatformLogs(model.SourceScope) []DiscoveredLog {
	return nil
}

func expandDiscoveredLog(log DiscoveredLog, _ model.SourceScope) []DiscoveredLog {
	return []DiscoveredLog{log}
}
