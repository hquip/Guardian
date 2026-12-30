//go:build linux

package forensics

import (
	"time"

	"guardian/model"
)

func CollectAuditLogFixture(dir string) []model.EventLogItem {
	return AuditLogFindings(ReadAuditEvents(dir, time.Time{}, model.SourceScope{}), model.SourceScope{})
}
