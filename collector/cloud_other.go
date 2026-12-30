//go:build !linux

package collector

func collectCloudEnvironment() []PersistenceItem {
	scope := SourceFor(DimPersistence, partCloudEnv)
	scope.MissingDep("/proc/*/environ", "当前平台没有 Linux procfs")
	scope.MissingDep("docker / crictl", "容器环境采集仅在 Linux 上受支持")
	return nil
}
