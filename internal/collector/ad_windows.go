//go:build windows

package collector

import (
	_ "embed"
	"time"
)

//go:embed ad_windows.ps1
var adPowerShell string

func CollectADTriage() []PersistenceItem {
	src := SourceFor(DimPersistence, partADTriage)
	return collectADSnapshot(src, psRunJSON(adPowerShell, 5*time.Minute), time.Now())
}
