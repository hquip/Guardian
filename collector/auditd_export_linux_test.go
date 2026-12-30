//go:build linux

package collector

import "time"

func CollectAuditLogFixture(dir string) []EventLogItem {
	return auditLogFindings(readAuditEvents(dir, time.Time{}, SourceScope{}), SourceScope{})
}
