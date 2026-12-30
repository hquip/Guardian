//go:build !linux && !windows

package forensics

import (
	"errors"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectConfigTimeline 在本平台无实现，返回空。
func CollectConfigTimeline(days int) []model.FileTimelineItem { return nil }

// DumpProcessMem 在本平台无实现。Linux 与 Windows 上均可用。
func DumpProcessMem(pid int, outPath string) (string, error) {
	return "", errors.New(shared.UnsupportedOnThisPlatform("进程内存 dump"))
}

// ProcessGraph 在本平台无实现。Linux 与 Windows 上均可用。
func ProcessGraph(pid int) string { return shared.UnsupportedOnThisPlatform("进程画像") }
