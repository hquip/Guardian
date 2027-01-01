package host

import (
	"guardian/model"
	"os"
	"strings"
	"testing"
)

func TestInactiveAuditdRisk(t *testing.T) {
	for _, tt := range []struct {
		cmdline string
		score   int
	}{
		{"ro audit=0 security=kysec", 25},
		{"audit=off", 25},
		{"audit=OFF audit=on", 25},
		{"audit=1", 60},
		{"audit=0 audit=1", 25},
		{"audit=1 audit=0", 25},
		{"audit=off audit=invalid", 25},
		{"audit=offly", 60},
		{"noaudit=0", 60},
		{`param="audit=0 hidden" audit=1`, 60},
		{`param="word audit=0 word"`, 60},
		{`audit="0"`, 25},
		{"-- audit=0", 60},
		{"", 60},
	} {
		score, reason := inactiveAuditdRisk(tt.cmdline)
		if score != tt.score || (score == 25) != strings.Contains(reason, "audit=") {
			t.Errorf("cmdline %q: got %d (%s), want %d", tt.cmdline, score, reason, tt.score)
		}
	}
}

func TestAuditRuntimeRulesEmpty(t *testing.T) {
	for _, tt := range []struct {
		body  string
		state model.SourceState
		want  bool
	}{
		{"No rules\n", model.SourceRead, true},
		{"-w /etc/passwd -p wa", model.SourceRead, false},
		{"No rules\n", model.SourceNoPermission, false},
		{"", model.SourceRead, false},
	} {
		if got := auditRuntimeRulesEmpty(tt.body, tt.state); got != tt.want {
			t.Errorf("body %q state %q: got %t, want %t", tt.body, tt.state, got, tt.want)
		}
	}
}

func TestAuditRulesReadStatus(t *testing.T) {
	const main = "/etc/audit/audit.rules"
	const dir = "/etc/audit/rules.d"
	for _, tt := range []struct {
		name, body string
		fileState  model.SourceState
		dirErr     error
		empty      bool
	}{
		{"configured", "-w /etc/passwd -p wa", model.SourceRead, nil, false},
		{"empty", "# default\n-D\n-b 8192\n--backlog_wait_time 60000", model.SourceRead, nil, true},
		{"missing", "", model.SourceNotFound, os.ErrNotExist, false},
		{"directory denied", "", model.SourceRead, os.ErrPermission, false},
		{"file denied", "", model.SourceNoPermission, nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tr := model.NewSourceTracker()
			got, configured := auditRuleConfig(main, dir, tr.Scope(model.DimPersistence, "防御绕过"),
				func(string, int64) (string, model.SourceState, string) { return tt.body, tt.fileState, "" },
				func(string) ([]os.DirEntry, error) { return nil, tt.dirErr })
			if got != tt.empty {
				t.Fatalf("empty = %t, want %t", got, tt.empty)
			}
			if configured != (tt.name == "configured") {
				t.Fatalf("unexpected configured audit rules: %t", configured)
			}
			dbAssertState(t, tr.List(), main, tt.fileState)
			if tt.dirErr == os.ErrPermission {
				dbAssertState(t, tr.List(), dir, model.SourceNoPermission)
			}
		})
	}
}
