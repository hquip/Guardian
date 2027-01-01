//go:build !windows && !linux && !darwin

package forensics

import (
	"guardian/model"
	"guardian/rules"
)

// CollectEventLogs 日志审计在 Windows、Linux 和 macOS 上各有实现，
// 其它平台返回空集。
func CollectEventLogs(days int) []model.EventLogItem {
	return []model.EventLogItem{}
}

func CollectEventLogsObserved(days int, _ rules.SigmaObserver) []model.EventLogItem {
	return CollectEventLogs(days)
}
