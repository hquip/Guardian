package scan

import (
	"sort"
	"strings"
	"time"

	"guardian/buildinfo"
	"guardian/collector/offline"
	"guardian/ioc/indicators"
	"guardian/model"
)

// OfflineOptions selects evidence to analyze without reading live host state.
type OfflineOptions struct {
	EVTXPath     string
	DiskPath     string
	MemDumpPath  string
	EvidencePath string
	TimelineDays int
	IOC          indicators.Set
	Allow        indicators.Set
}

// RunOffline analyzes the selected evidence and runs the shared reporting pipeline.
func RunOffline(opts OfflineOptions) *model.ScanResult {
	start := time.Now()
	r := &model.ScanResult{
		Host:        model.HostInfo{Hostname: model.EnvOffline},
		ToolVersion: buildinfo.Short(),
		ScanTime:    start.Format("2006-01-02 15:04:05"),
		Runtime: model.RuntimeEnv{
			Kind:  model.EnvOffline,
			Scope: []string{"仅分析提供的离线证据；未扫描当前主机"},
		},
	}
	done := map[string]bool{}
	merge := func(source string, part model.ScanResult) {
		r.Runtime.Evidence = append(r.Runtime.Evidence, source)
		for _, status := range part.Sources {
			if strings.HasPrefix(status.Part, "离线") && (status.Source == source || strings.HasPrefix(status.Source, source+":") || strings.HasPrefix(status.Source, source+"#")) {
				switch status.Dimension {
				case model.DimAccounts, model.DimPersistence, model.DimCmdHistory, model.DimLogAudit, model.DimFileTimeline, model.DimMemShell, model.DimIntegrity, model.DimRules:
					done[status.Dimension] = true
				}
			}
		}
		applyOfflinePolicy(&part, source, opts.IOC, opts.Allow)
		r.EventLogs = append(r.EventLogs, part.EventLogs...)
		r.Accounts = append(r.Accounts, part.Accounts...)
		r.Persistence = append(r.Persistence, part.Persistence...)
		r.CmdHistory = append(r.CmdHistory, part.CmdHistory...)
		r.FileTimeline = append(r.FileTimeline, part.FileTimeline...)
		r.MemoryAnomalies = append(r.MemoryAnomalies, part.MemoryAnomalies...)
		r.RuleHits = append(r.RuleHits, part.RuleHits...)
		r.Findings = append(r.Findings, part.Findings...)
		r.Sources = append(r.Sources, part.Sources...)
	}
	if opts.EVTXPath != "" {
		rows, sources := offline.AnalyzeEVTX(opts.EVTXPath, opts.TimelineDays)
		done[model.DimLogAudit] = true
		merge(opts.EVTXPath, model.ScanResult{EventLogs: rows, Sources: sources})
	}
	if opts.DiskPath != "" {
		out, sources := offline.AnalyzeDiskImage(opts.DiskPath, opts.TimelineDays)
		merge(opts.DiskPath, model.ScanResult{EventLogs: out.EventLogs, Accounts: out.Accounts, Persistence: out.Persistence,
			CmdHistory: out.CmdHistory, FileTimeline: out.FileTimeline, Findings: out.Findings, Sources: sources})
	}
	if opts.MemDumpPath != "" {
		out, sources := offline.AnalyzeMemoryDump(opts.MemDumpPath, &opts.IOC)
		if len(out.RuleHits) != 0 || offlineReadAny(sources) {
			done[model.DimRules] = true
		}
		merge(opts.MemDumpPath, model.ScanResult{MemoryAnomalies: out.Anomalies, RuleHits: out.RuleHits, Findings: out.Findings, Sources: sources})
	}
	if opts.EvidencePath != "" {
		out, sources := offline.AnalyzeEvidencePackage(opts.EvidencePath, opts.TimelineDays, &opts.IOC)
		merge(opts.EvidencePath, model.ScanResult{EventLogs: out.EventLogs, Accounts: out.Accounts, Persistence: out.Persistence,
			CmdHistory: out.CmdHistory, RuleHits: out.RuleHits, Findings: out.Findings, Sources: sources})
	}

	r.EventLogs = append(r.EventLogs, CollectCorrelations(r)...)
	r.Timeline = BuildTimeline(r)
	done[model.DimTimeline] = len(r.Timeline) > 0 || offlineReadAny(r.Sources)
	sort.SliceStable(r.Findings, func(i, j int) bool { return r.Findings[i].RiskScore > r.Findings[j].RiskScore })
	r.Coverage = model.BuildOfflineCoverage(r, done)
	Resummarize(r)
	r.DurationMs = time.Since(start).Milliseconds()
	return r
}

func offlineReadAny(sources []model.SourceStatus) bool {
	for _, s := range sources {
		if s.Count > 0 && (s.Status == model.SourceRead || s.Status == model.SourcePartial) {
			return true
		}
	}
	return false
}

type offlineFindingRow struct {
	category, title, source string
	level                   *model.RiskLevel
	score                   *int
	reasons                 *[]string
}

func (r offlineFindingRow) finding() model.Finding {
	return model.Finding{Category: r.category, Title: r.title, Source: r.source,
		RiskLevel: *r.level, RiskScore: *r.score, RiskReasons: *r.reasons}
}

func applyOfflinePolicy(r *model.ScanResult, source string, ioc, allow indicators.Set) {
	rows := offlineFindingRows(r, source)
	type findingKey struct{ category, title, reasons string }
	key := func(f model.Finding) findingKey {
		return findingKey{f.Category, f.Title, strings.Join(f.RiskReasons, "\x00")}
	}
	originals := make(map[findingKey][]model.Finding)
	for _, f := range r.Findings {
		if !f.Standalone {
			k := key(f)
			originals[k] = append(originals[k], f)
		}
	}
	keys := make([]findingKey, len(rows))
	for i, row := range rows {
		keys[i] = key(row.finding())
	}
	indicators.Annotate(r, ioc)
	indicators.ApplyWhitelist(r, allow)
	// An IOC observed in raw content is already annotated by the analyzer.
	// Its allowlist key is the matched indicator, not the package filename.
	accept := func(reasons []string) bool {
		for _, reason := range reasons {
			if token, ok := strings.CutPrefix(reason, "IOC:"); ok && allow.MatchText(token) != "" {
				return true
			}
		}
		return false
	}
	clear := func(row offlineFindingRow) {
		*row.level, *row.score = model.RiskInfo, 0
		*row.reasons = append([]string{"✓ 命中白名单基线，已降级为正常"}, *row.reasons...)
	}
	for i := range r.MemoryAnomalies {
		a := &r.MemoryAnomalies[i]
		if accept(a.RiskReasons) || allow.MatchText(a.Path) != "" {
			clear(offlineFindingRow{level: &a.RiskLevel, score: &a.RiskScore, reasons: &a.RiskReasons})
		}
	}
	for i := range r.RuleHits {
		h := &r.RuleHits[i]
		if allow.MatchText(h.Rule+" "+h.Matched) != "" {
			clear(offlineFindingRow{level: &h.RiskLevel, score: &h.RiskScore, reasons: &h.RiskReasons})
		}
	}
	findings := make([]model.Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if f.Standalone && !(f.Category != model.DimIntegrity && accept(f.RiskReasons)) {
			findings = append(findings, f)
		}
	}
	for i, row := range rows {
		k := keys[i]
		if old := originals[k]; len(old) > 0 {
			row.source = old[0].Source
			originals[k] = old[1:]
		}
		if *row.level == model.RiskHigh {
			findings = append(findings, row.finding())
		}
	}
	for _, f := range r.Findings {
		if !f.Standalone {
			k := key(f)
			if old := originals[k]; len(old) > 0 {
				findings = append(findings, old...)
				delete(originals, k)
			}
		}
	}
	r.Findings = findings
}

func offlineFindingRows(r *model.ScanResult, source string) []offlineFindingRow {
	var rows []offlineFindingRow
	for i := range r.Accounts {
		v := &r.Accounts[i]
		rows = append(rows, offlineFindingRow{model.DimAccounts, v.Username, source, &v.RiskLevel, &v.RiskScore, &v.RiskReasons})
	}
	for i := range r.Persistence {
		v := &r.Persistence[i]
		rows = append(rows, offlineFindingRow{model.DimPersistence, v.Category + ": " + v.Name, v.Location, &v.RiskLevel, &v.RiskScore, &v.RiskReasons})
	}
	for i := range r.CmdHistory {
		v := &r.CmdHistory[i]
		rows = append(rows, offlineFindingRow{model.DimCmdHistory, v.User + " (" + v.Shell + ")", v.Source, &v.RiskLevel, &v.RiskScore, &v.RiskReasons})
	}
	for i := range r.EventLogs {
		v := &r.EventLogs[i]
		rows = append(rows, offlineFindingRow{model.DimLogAudit, v.Category, source, &v.RiskLevel, &v.RiskScore, &v.RiskReasons})
	}
	for i := range r.FileTimeline {
		v := &r.FileTimeline[i]
		rows = append(rows, offlineFindingRow{model.DimFileTimeline, v.Name, source + ":" + v.Path, &v.RiskLevel, &v.RiskScore, &v.RiskReasons})
	}
	for i := range r.MemoryAnomalies {
		v := &r.MemoryAnomalies[i]
		rows = append(rows, offlineFindingRow{model.DimMemShell, v.Kind, source, &v.RiskLevel, &v.RiskScore, &v.RiskReasons})
	}
	for i := range r.RuleHits {
		v := &r.RuleHits[i]
		rows = append(rows, offlineFindingRow{model.DimRules, v.Rule, v.Path, &v.RiskLevel, &v.RiskScore, &v.RiskReasons})
	}
	return rows
}
