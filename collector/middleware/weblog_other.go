//go:build !linux && !windows

package middleware

import "guardian/model"

// CollectWebServerLogs 在本平台无实现，返回空。
func CollectWebServerLogs(days int) []model.EventLogItem { return nil }
