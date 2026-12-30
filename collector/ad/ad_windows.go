//go:build windows

package ad

import (
	_ "embed"
	"fmt"
	"os"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

//go:embed ad_windows.ps1
var adPowerShell string

func CollectADTriage() []model.PersistenceItem {
	src := shared.SourceFor(model.DimPersistence, Part)
	remote := adRemoteChecks.Load()
	data := shared.PSRunJSONStdin(fmt.Sprintf("$Remote = $%t\n", remote)+adPowerShell, 5*time.Minute)
	items := collectADSnapshot(src, data, time.Now())
	targets := adProbeTargets(data)
	if len(targets) == 0 {
		return items
	}
	if !remote {
		src.Record(adProbe, model.SourceMissingDep, 0, fmt.Sprintf("%d 个注册端点未实测；使用 -ad-remote", len(targets)))
		return items
	}
	var factory adHandshakeFactory
	if adAuthProbe.Load() {
		factory = newSSPINTLM
	}
	hostname, _ := os.Hostname()
	probed, state, count, detail := adProbeFindings(targets, factory, func(host string) bool {
		short, _, _ := strings.Cut(host, ".")
		return strings.EqualFold(short, hostname) || strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1"
	})
	src.Record(adProbe, state, count, detail)
	return append(items, probed...)
}
