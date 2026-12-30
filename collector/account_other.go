//go:build !linux && !windows

package collector

// CollectAccounts 账号安全排查在 Linux（/etc/passwd 等）与 Windows（本地账号）上各有实现，
// 其它平台返回空集。
func CollectAccounts() []AccountItem {
	return []AccountItem{}
}
