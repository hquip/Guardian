//go:build !windows && !linux

package collector

// CollectExecArtifacts 在未实现执行痕迹采集的平台返回空。
func CollectExecArtifacts() []ExecArtifactItem { return nil }
