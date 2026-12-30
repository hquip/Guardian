//go:build !linux

package cloud

import (
	"guardian/collector/shared"
	"guardian/model"
)

func CollectEnvironment() []model.PersistenceItem {
	scope := shared.SourceFor(model.DimPersistence, PartEnvironment)
	scope.MissingDep("/proc/*/environ", "当前平台没有 Linux procfs")
	scope.MissingDep("docker / crictl", "容器环境采集仅在 Linux 上受支持")
	return nil
}
