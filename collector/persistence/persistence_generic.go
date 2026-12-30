//go:build !windows && !linux

package persistence

import (
	"guardian/model"
)

// CollectPersistence 在非 Windows/Linux 平台上暂不采集持久化项。
func CollectPersistence() []model.PersistenceItem {
	return []model.PersistenceItem{}
}
