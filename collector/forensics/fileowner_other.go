//go:build !linux && !windows

package forensics

import "os"

// fileOwner：非 Linux/Windows 平台暂不解析属主，返回空。
func FileOwner(os.FileInfo) string { return "" }
