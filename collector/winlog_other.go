//go:build !windows && !linux

package collector

// CollectEventLogs 日志审计在 Windows（evtx）与 Linux（auth.log/history）上各有实现，
// 其它平台返回空集。
func CollectEventLogs(days int) []EventLogItem {
	return []EventLogItem{}
}
