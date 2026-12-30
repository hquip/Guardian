//go:build !windows

package forensics

import (
	"time"

	"guardian/model"
)

func collectNativeDiscoveredLog(DiscoveredLog, time.Time, model.SourceScope) ([]model.EventLogItem, bool) {
	return nil, false
}

func defaultPlatformDiscoveredLog(string) bool { return false }
