//go:build !linux && !windows && !darwin

package host

import (
	"guardian/model"
)

// CollectNetRecon 网络现场快照(DNS/ARP/监听端口)已在 Windows、Linux 与 macOS 实现，其它平台返回空。
func CollectNetRecon() []model.NetReconItem { return nil }
