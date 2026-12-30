//go:build !linux && !windows

package host

import (
	"guardian/model"
)

// CollectDefenseEvasion 防御绕过/痕迹清除检测已在 Windows（注册表/服务）与 Linux
// （SELinux/AppArmor/auditd/日志清空/命令历史）上实现，其它平台返回空。
// 标签必须显式排除 linux，理由同 netrecon_other.go：写成 !windows 会让 Linux
// 静默用上这个空壳，于是「防御被禁用」这一整类痕迹在 Linux 上永远查不出来。
func CollectDefenseEvasion() []model.PersistenceItem { return nil }
