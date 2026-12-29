//go:build !windows

package collector

// CollectExecArtifacts 程序执行痕迹(Prefetch/UserAssist)目前仅 Windows 实现，其它平台返回空。
func CollectExecArtifacts() []ExecArtifactItem { return nil }
