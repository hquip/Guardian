package host

import (
	"github.com/shirou/gopsutil/v3/host"

	"guardian/model"
)

// CollectHost 采集被排查主机的基础信息。
func CollectHost() model.HostInfo {
	info, err := host.Info()
	if err != nil || info == nil {
		return model.HostInfo{}
	}
	return model.HostInfo{
		Hostname:    info.Hostname,
		OS:          info.OS,
		Platform:    info.Platform,
		PlatformVer: info.PlatformVersion,
		KernelArch:  info.KernelArch,
		BootTime:    int64(info.BootTime),
	}
}
