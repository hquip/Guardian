package shared

import (
	"strings"
)

// firstLine 返回文本首个非空行（已 TrimSpace）。
//
// 用于把 /proc/version、systemd 单元内容这类多行文本压成一句摘要。原先它待在
// schedmod_linux.go 里，是个纯字符串函数却锁在 //go:build linux 后面——按本项目的
// 规矩这类函数一律下沉到不带标签的文件，否则它在开发机上永远无法被测到。
func FirstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return ""
}
