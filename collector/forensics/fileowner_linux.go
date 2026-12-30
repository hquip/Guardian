//go:build linux

package forensics

import (
	"os"

	"guardian/collector/shared"
)

// fileOwner 复用 SUID 排查里的属主解析（root / uid=N）。
func FileOwner(info os.FileInfo) string { return shared.LinuxFileOwner(info) }
