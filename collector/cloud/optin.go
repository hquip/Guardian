package cloud

import "sync/atomic"

var cloudIMDSOn atomic.Bool

// SetCloudIMDS 开关云元数据 IMDSv1 检查（opt-in -cloud-imds）。默认关：会向本机以外的元数据地址发请求。
func SetCloudIMDS(on bool) { cloudIMDSOn.Store(on) }

func IMDSEnabled() bool { return cloudIMDSOn.Load() }
