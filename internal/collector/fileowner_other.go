//go:build !linux && !windows

package collector

import "os"

// fileOwner：非 Linux/Windows 平台暂不解析属主，返回空。
func fileOwner(os.FileInfo) string { return "" }
