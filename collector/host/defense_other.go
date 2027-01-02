//go:build !linux && !windows && !darwin

package host

import (
	"guardian/model"
)

// CollectDefenseEvasion 防御绕过/痕迹清除检测已在 Windows、Linux 与 macOS 上实现，其它平台返回空。
func CollectDefenseEvasion() []model.PersistenceItem { return nil }
