//go:build !linux && !windows

package host

import (
	"guardian/model"
)

// CollectNetRecon 网络现场快照(DNS/ARP/监听端口)已在 Windows 与 Linux 实现，其它平台返回空。
// 标签必须显式排除 linux：写成 !windows 会让 Linux 也编译进这个空壳，
// 于是 Linux 上「网络快照」永远是 0 条，界面呈现为「已扫描、无异常」——
// 取证工具报假阴性比报错更危险，因为使用者不会去复核一个看起来干净的结论。
func CollectNetRecon() []model.NetReconItem { return nil }
