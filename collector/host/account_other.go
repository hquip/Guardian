//go:build !linux && !windows && !darwin

package host

import (
	"guardian/model"
)

// CollectAccounts 账号安全排查在 Linux、Windows 与 macOS 上各有实现，其它平台返回空集。
func CollectAccounts() []model.AccountItem {
	return []model.AccountItem{}
}
