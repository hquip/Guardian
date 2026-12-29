//go:build linux

package collector

import "os"

// fileOwner 复用 SUID 排查里的属主解析（root / uid=N）。
func fileOwner(info os.FileInfo) string { return suidOwner(info) }
