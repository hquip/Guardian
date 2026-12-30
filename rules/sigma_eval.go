package rules

import (
	"fmt"
	"runtime"
	"sort"
	"strings"

	"guardian/model"
)

type SigmaEvaluator struct {
	streams  map[string][]*Sigma
	read     map[string]int
	hits     []model.EventLogItem
	limited  bool
	reported map[sigmaHitKey]bool
}

type sigmaHitKey struct {
	rule            *Sigma
	channel, record string
}

func NewSigmaEvaluator(list []*Sigma, web bool, scope model.SourceScope) *SigmaEvaluator {
	ev := &SigmaEvaluator{streams: map[string][]*Sigma{}, read: map[string]int{}}
	for _, rule := range list {
		if (rule.stream == SigmaWeb) != web {
			continue
		}
		if !web && !strings.HasPrefix(rule.stream, runtime.GOOS+"/") {
			scope.Record(rule.Source+" ["+rule.Title+"]", model.SourceUnsupported, 0, "Sigma logsource "+rule.stream+" is unavailable on "+runtime.GOOS)
			continue
		}
		stream := rule.stream
		if stream == SigmaAuth && rule.service != "auth" {
			stream += "/" + rule.service
		}
		ev.streams[stream] = append(ev.streams[stream], rule)
	}
	return ev
}

func (ev *SigmaEvaluator) Observer() SigmaObserver {
	if len(ev.streams) == 0 {
		return nil
	}
	return ev.observe
}

func (ev *SigmaEvaluator) observe(e SigmaEvent) {
	streams := sigmaEventStreams(e)
	if e.Stream == SigmaAuth && e.Fields["provider_name"] != "" {
		streams = append(streams, SigmaAuth+"/"+e.Fields["provider_name"])
	}
	for _, stream := range streams {
		if len(ev.streams[stream]) == 0 {
			continue
		}
		ev.read[stream]++
		for _, r := range ev.streams[stream] {
			key := sigmaHitKey{r, strings.ToLower(e.Channel), e.RecordKey}
			if e.RecordKey != "" && ev.reported[key] {
				continue
			}
			if r.match(e) {
				if len(ev.hits) >= 300 {
					ev.limited = true
					return
				}
				if e.RecordKey != "" {
					if ev.reported == nil {
						ev.reported = make(map[sigmaHitKey]bool)
					}
					ev.reported[key] = true
				}
				ev.hits = append(ev.hits, sigmaFinding(r, e))
			}
		}
	}
}

func (ev *SigmaEvaluator) Findings(scope model.SourceScope) []model.EventLogItem {
	var streams []string
	for stream := range ev.streams {
		streams = append(streams, stream)
	}
	sort.Strings(streams)
	for _, stream := range streams {
		n := ev.read[stream]
		name := "Sigma " + stream
		if n == 0 {
			scope.Unavailable(name, "no mapped events were available; no rule conclusion for this logsource")
		} else if strings.HasPrefix(stream, "windows/") {
			scope.HitLimit(name, n, "evaluated Guardian's selected Windows event IDs and retained records, not the full channel")
		} else {
			scope.Read(name, n, fmt.Sprintf("evaluated %d imported rules against mapped records", len(ev.streams[stream])))
		}
	}
	if ev.limited {
		scope.HitLimit("Sigma findings", len(ev.hits), "additional event matches were not reported")
	}
	return ev.hits
}

func sigmaFinding(r *Sigma, e SigmaEvent) model.EventLogItem {
	level, score := model.RiskLow, 20
	switch r.Level {
	case "medium":
		level, score = model.RiskMedium, 40
	case "high":
		level, score = model.RiskMedium, 55
	case "critical":
		level, score = model.RiskHigh, 75
	}
	detail := fmt.Sprintf("Sigma ID=%s level=%s tags=%s (%s)", r.ID, r.Level, strings.Join(r.Tags, ", "), r.Source)
	return model.EventLogItem{
		Time: e.Time, Channel: e.Channel, EventID: e.EventID, Category: "Sigma: " + r.Title, Detail: detail,
		RiskLevel: level, RiskScore: score, RiskReasons: []string{detail},
		SigmaRule: &model.SigmaRuleInfo{ID: r.ID, Title: r.Title, Level: r.Level, Tags: r.Tags, Source: r.Source},
	}
}
