//go:build !linux

package collector

// CollectIntegrity 系统命令完整性校验依赖 rpm/dpkg，目前仅 Linux 实现；其它平台返回空。
func CollectIntegrity() []IntegrityItem { return nil }
