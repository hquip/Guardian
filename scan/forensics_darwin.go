package scan

import (
	"guardian/collector/forensics"
	"guardian/model"
)

func CollectForensicsPersist(_ int) forensicsPersistSnapshot {
	return forensicsPersistSnapshot{findings: forensics.CollectMacTCC()}
}

func RefreshForensicsPersist(base []model.PersistenceItem, _ int) []model.PersistenceItem {
	return base
}
