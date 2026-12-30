//go:build !windows && !linux

package forensics

import (
	"guardian/model"
)

// CollectEventLogs 日志审计在 Windows（evtx）与 Linux（auth.log/history）上各有实现，
// 其它平台返回空集。
func CollectEventLogs(days int) []model.EventLogItem {
	return []model.EventLogItem{}
}
