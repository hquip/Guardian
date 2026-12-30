//go:build windows

package collector

import "os"

// fileOwner：Windows 取文件属主需 SID→账户转换，成本高，时间线以路径/时间/特征为主，留空。
func fileOwner(os.FileInfo) string { return "" }
