//go:build linux

package collector

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxFileExecutionArtifacts(t *testing.T) {
	tmp, proc := t.TempDir(), t.TempDir()
	tr := NewSourceTracker()
	scope := tr.Scope(DimExecArtifacts, "执行痕迹")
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
	if got := procExecArtifacts(proc, []string{tmp}, scope); len(got) != 1 || got[0].RiskLevel != RiskHigh {
		t.Fatal(got)
	}
	for _, status := range tr.List() {
		if status.Source == filepath.Join(proc, "6", "exe") && status.Status == SourceNotFound {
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
