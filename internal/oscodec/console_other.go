//go:build !windows

// Package oscodec 处理外部命令输出的字符编码。
package oscodec

// Console 非 Windows 平台命令输出本就是 UTF-8，原样返回。
func Console(b []byte) string { return string(b) }
