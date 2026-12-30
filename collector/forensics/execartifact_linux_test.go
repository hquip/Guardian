//go:build linux

package forensics

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/model"
)

func TestLinuxFileExecutionArtifacts(t *testing.T) {
	tmp, proc := t.TempDir(), t.TempDir()
	tr := model.NewSourceTracker()
	scope := tr.Scope(model.DimExecArtifacts, "执行痕迹")
	if got := tempExecArtifacts(tmp, scope); len(got) != 0 {
		t.Fatal(got)
	}
	exe := filepath.Join(tmp, "script")
	if err := os.WriteFile(exe, nil, 0700); err != nil {
		t.Fatal(err)
	}
	if got := tempExecArtifacts(tmp, scope); len(got) != 1 || got[0].Name != exe ||
		!strings.Contains(got[0].Detail, "atime=") || !strings.Contains(got[0].Detail, "mtime=") {
		t.Fatal(got)
	}
	for _, pid := range []string{"5", "6"} {
		if err := os.Mkdir(filepath.Join(proc, pid), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(exe+" (deleted)", filepath.Join(proc, "5", "exe")); err != nil {
		t.Fatal(err)
	}
	if got := procExecArtifacts(proc, []string{tmp}, scope); len(got) != 1 || got[0].RiskLevel != model.RiskHigh {
		t.Fatal(got)
	}
	for _, status := range tr.List() {
		if status.Source == filepath.Join(proc, "6", "exe") && status.Status == model.SourceNotFound {
			return
		}
	}
	t.Fatal(tr.List())
}

func TestProcessAccountingCommandColumn(t *testing.T) {
	for _, tt := range []struct {
		line, name string
	}{
		{"acct marker            ubuntu   __         0.00 secs Tue Dec 29 09:15", "acct marker"},
		{"sudo             S     ubuntu   __         0.00 secs Tue Dec 29 09:15", "sudo"},
		{"", ""},
		{"truncated", ""},
	} {
		got := processAccountingArtifacts([]byte(tt.line))
		if tt.name == "" {
			if len(got) != 0 {
				t.Errorf("line %q produced artifacts: %+v", tt.line, got)
			}
		} else if len(got) != 1 || got[0].Name != tt.name || got[0].Detail != tt.line {
			t.Errorf("line %q produced artifacts: %+v, want command %q", tt.line, got, tt.name)
		}
	}
}

func TestCollectJournalExecArtifactsSourceStatus(t *testing.T) {
	const entry = "2026-01-01T00:00:00+00:00 sudo: COMMAND=/bin/true\n"
	for _, tt := range []struct {
		name, script string
		state        model.SourceState
		count, items int
	}{
		{"read", "printf '%s' '" + entry + "'", model.SourceRead, len(entry), 1},
		{"empty", "exit 0", model.SourceRead, 0, 0},
		{"line limit", "printf '%s' '" + strings.Repeat(entry, 501) + "'", model.SourceHitLimit, 500, 500},
		{"partial permission", "printf '%s' '" + strings.Repeat(entry, 501) + "'; echo 'permission denied' >&2; exit 1", model.SourceNoPermission, 501 * len(entry), 500},
		{"missing command", "", model.SourceMissingDep, 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			bin := t.TempDir()
			t.Setenv("PATH", bin)
			if tt.script != "" {
				if err := os.WriteFile(filepath.Join(bin, "journalctl"), []byte("#!/bin/sh\n"+tt.script+"\n"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			tr := model.NewSourceTracker()
			if got := collectJournalExecArtifacts(tr.Scope(model.DimExecArtifacts, "执行痕迹")); len(got) != tt.items {
				t.Fatalf("got %d artifacts, want %d", len(got), tt.items)
			}
			got := tr.List()
			if len(got) != 1 || got[0].Source != "journalctl (sudo/cron)" || got[0].Status != tt.state || got[0].Count != tt.count {
				t.Fatalf("got %+v, want one journal source with status %s, count %d", got, tt.state, tt.count)
			}
		})
	}
}
