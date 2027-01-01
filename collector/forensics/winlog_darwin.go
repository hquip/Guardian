package forensics

import (
	"sort"

	"guardian/collector/shared"
	"guardian/model"
	"guardian/rules"
)

func CollectEventLogsObserved(days int, _ rules.SigmaObserver) []model.EventLogItem {
	return CollectEventLogs(days)
}

func CollectEventLogs(days int) []model.EventLogItem {
	src := shared.SourceFor(model.DimLogAudit, shared.PartSysLog)
	days = shared.NormDays(days)
	fs := make(chan []model.EventLogItem, 1)
	go func() { fs <- collectFSEvents(days, src) }()
	out := collectUnifiedLog(days, src)
	out = append(out, (<-fs)...)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.RiskScore != b.RiskScore {
			return a.RiskScore > b.RiskScore
		}
		if a.Time != b.Time {
			return a.Time > b.Time
		}
		if a.Channel == "macOS FSEvents" && b.Channel == a.Channel {
			return false
		}
		return a.Detail < b.Detail
	})
	return ApplyEventLogCap(out, 500)
}
