//go:build !windows && !linux

package forensics

import "guardian/model"

// CollectExecArtifacts 在未实现执行痕迹采集的平台返回空。
func CollectExecArtifacts() []model.ExecArtifactItem { return nil }
