//go:build !windows && !linux

package collector

// CollectPersistence 在非 Windows/Linux 平台上暂不采集持久化项。
func CollectPersistence() []PersistenceItem {
	return []PersistenceItem{}
}
