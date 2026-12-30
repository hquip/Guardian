//go:build windows

package shared

import (
	"strings"
)

// byovdDrivers 已知易受攻击 / 被滥用的驱动文件名（BYOVD）。
var byovdDrivers = []string{
	"rtcore64", "gdrv.sys", "dbutil_2_3", "amsdk", "wnbios", "winio", "winring0",
	"procexp152", "aswarpot", "mhyprot", "kprocesshacker", "gmer", "asrdrv",
	"msio64", "phymemx64", "atillk64", "pcdsrvc", "viragt64", "htsysm72", "ene.sys",
	"semav6msr", "speedfan", "nvflash", "asupio", "iqvw64", "dbk64", "truesight",
}

func MatchBYOVDDriver(driverPath string) string {
	base := WinEvidenceBase(strings.Trim(strings.TrimSpace(driverPath), `"`))
	for _, driver := range byovdDrivers {
		filename := driver
		if !strings.HasSuffix(filename, ".sys") {
			filename += ".sys"
		}
		if base == filename {
			return driver
		}
	}
	return ""
}
