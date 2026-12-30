package scan

import (
	"guardian/collector/forensics"
	"guardian/collector/middleware"
	"guardian/collector/shared"
	"guardian/model"
	"guardian/rules"
)

func (opt ScanOptions) importedRules() rules.Imported {
	if opt.ImportedRules == nil {
		return rules.Imported{}
	}
	return *opt.ImportedRules
}

func collectEventRules(opt ScanOptions, normal func(int) []model.EventLogItem) []model.EventLogItem {
	sigma := opt.importedRules().Sigma
	if opt.SkipRules || len(sigma) == 0 {
		return normal(opt.TimelineDays)
	}
	scope := shared.SourceFor(model.DimLogAudit, "Sigma event evaluation")
	ev := rules.NewSigmaEvaluator(sigma, false, scope)
	events := forensics.CollectEventLogsObserved(opt.TimelineDays, ev.Observer())
	return append(events, ev.Findings(scope)...)
}

type webRulesResult struct {
	logs     []model.WebLogItem
	findings []model.EventLogItem
}

func collectWebRules(opt ScanOptions, normal func(int) []model.WebLogItem) webRulesResult {
	sigma := opt.importedRules().Sigma
	if opt.SkipRules || opt.SkipEventLogs || len(sigma) == 0 {
		return webRulesResult{logs: normal(opt.TimelineDays)}
	}
	scope := shared.SourceFor(model.DimWebLog, "Sigma web evaluation")
	ev := rules.NewSigmaEvaluator(sigma, true, scope)
	logs := middleware.CollectWebAccessLogObserved(opt.TimelineDays, ev.Observer())
	return webRulesResult{logs: logs, findings: ev.Findings(scope)}
}

func recordSigmaOmissions(opt ScanOptions) {
	if opt.SkipRules {
		return
	}
	scope := shared.SourceFor(model.DimLogAudit, "Sigma import")
	imported := opt.importedRules()
	rules.RecordIssues(scope, imported.SigmaIssues)
	for _, r := range imported.Sigma {
		if opt.SkipEventLogs || opt.SkipWebLog && r.IsWeb() {
			scope.Record(r.Source+" ["+r.Title+"]", model.SourceUnsupported, 0, "required event or web log scan is disabled")
		}
	}
}
