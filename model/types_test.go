package model

import (
	"encoding/json"
	"testing"
	"time"
)

func TestScanResultOmitsInMemoryEvidence(t *testing.T) {
	plain := ScanResult{
		EventLogs:    []EventLogItem{{Detail: "redacted"}},
		CmdHistory:   []CmdHistoryItem{{Command: "redacted"}},
		FileTimeline: []FileTimelineItem{{Path: "/file"}},
	}
	res := ScanResult{
		EventLogs:    append([]EventLogItem(nil), plain.EventLogs...),
		CmdHistory:   append([]CmdHistoryItem(nil), plain.CmdHistory...),
		FileTimeline: append([]FileTimelineItem(nil), plain.FileTimeline...),
	}
	match := func(s string) bool { return s == "indicator" }
	res.EventLogs[0].SetHiddenCommandMatcher(match)
	res.EventLogs[0].LoginFailures = []LoginFailure{{Identity: LoginIdentity{User: "in-memory"}}}
	res.EventLogs[0].WinFailures = []time.Time{time.Unix(1, 0)}
	res.CmdHistory[0].SetHiddenCommandMatcher(match)
	res.FileTimeline[0].SetEvidenceScore(10)
	if !res.EventLogs[0].HiddenCommandContains("INDICATOR") ||
		!res.CmdHistory[0].HiddenCommandContains("INDICATOR") ||
		res.FileTimeline[0].EvidenceScore() != 10 {
		t.Fatal("in-memory evidence is unavailable")
	}
	want, err := json.Marshal(plain)
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Error("in-memory evidence changed the serialized result")
	}
}
