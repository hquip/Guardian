//go:build linux

package scan

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"guardian/collector/forensics"
	"guardian/collector/host"
	"guardian/model"
)

func TestLinuxTimelineHighRiskNeedsIndependentEvidence(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	for _, tt := range []struct {
		name            string
		mod             time.Time
		want            model.RiskLevel
		usesTrustedTime bool
	}{
		{"runtime.so", now.AddDate(0, -3, 0), model.RiskMedium, true},
		{"compile.out", now, model.RiskMedium, false},
		{"buildtool", now, model.RiskMedium, false},
		{"runtime.png", now.AddDate(0, -3, 0), model.RiskHigh, true},
		{"clock.so", time.Unix(0, 0), model.RiskHigh, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(dir, tt.name)
			if err := os.WriteFile(path, []byte("\x7fELF fixture"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(path, tt.mod, tt.mod); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			item, ok := forensics.ScoreTimelineFile(path, info, now, now.AddDate(0, 0, -forensics.TimelineRecentDays), map[string]string{})
			if !ok || item.RiskLevel != tt.want || item.Timestomp != tt.usesTrustedTime || (item.TrustUnix != 0) != tt.usesTrustedTime {
				t.Fatalf("got %+v (included=%v), want %s, trusted time=%v", item, ok, tt.want, tt.usesTrustedTime)
			}
		})
	}
}

func TestLinuxAccountHomeChangeDoesNotImplyAccountCreation(t *testing.T) {
	a := model.AccountItem{Username: "operator", UID: 1000, Shell: "/bin/bash", Sudo: "sudo",
		SSHKeys: 1, PasswdStatus: "已设密码", LastChange: time.Now().Format("2006-01-02 15:04")}
	host.ScoreAccount(&a, map[int]int{1000: 1}, true)
	if a.RiskLevel != model.RiskMedium || len(a.RiskReasons) != 2 {
		t.Fatalf("ordinary admin should retain two access findings, not high risk: %+v", a)
	}
	a.UID = 0
	host.ScoreAccount(&a, map[int]int{0: 2}, true)
	if a.RiskLevel != model.RiskHigh {
		t.Fatalf("unexpected UID 0 account should be high risk: %+v", a)
	}
}

func TestLinuxTimelineCapRetainsStrongerDemotedEvidence(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	makeItem := func(name string, mod time.Time) model.FileTimelineItem {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("\x7fELF fixture"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, mod, mod); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		item, ok := forensics.ScoreTimelineFile(path, info, now, now.AddDate(0, 0, -forensics.TimelineRecentDays), map[string]string{})
		if !ok {
			t.Fatalf("missing timeline evidence for %s", name)
		}
		return item
	}
	newer := makeItem("compile.out", now)
	older := makeItem("runtime.so", now.AddDate(0, -3, 0))
	high := makeItem("runtime.png", now)
	if newer.RiskLevel != model.RiskMedium || older.RiskLevel != model.RiskMedium || high.RiskLevel != model.RiskHigh {
		t.Fatalf("unexpected pre-sort levels: %s, %s, %s", newer.RiskLevel, older.RiskLevel, high.RiskLevel)
	}
	items := make([]model.FileTimelineItem, forensics.TimelineMaxItems)
	for i := range items {
		items[i] = newer
	}
	got := forensics.RankAndCapTimeline(append(items, older, high), forensics.TimelineRecentDays)
	if len(got) != forensics.TimelineMaxItems+1 || got[1].Name != high.Name || got[2].Name != older.Name {
		t.Fatalf("expected high-risk and older stronger evidence at the start of the capped timeline")
	}
}
