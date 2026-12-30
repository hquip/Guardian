//go:build !windows && !linux && !darwin

package persistence

import (
	"guardian/model"
)

// CollectPersistence 在其他平台上暂不采集持久化项。
func CollectPersistence() []model.PersistenceItem {
	return []model.PersistenceItem{}
}
