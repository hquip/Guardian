package host

import (
	"guardian/model"
	"os"
	"testing"
)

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
			got := auditRulesEmpty(main, dir, tr.Scope(model.DimPersistence, "防御绕过"),
				func(string, int64) (string, model.SourceState, string) { return tt.body, tt.fileState, "" },
				func(string) ([]os.DirEntry, error) { return nil, tt.dirErr })
			if got != tt.empty {
				t.Fatalf("empty = %t, want %t", got, tt.empty)
			}
			dbAssertState(t, tr.List(), main, tt.fileState)
			if tt.dirErr == os.ErrPermission {
				dbAssertState(t, tr.List(), dir, model.SourceNoPermission)
			}
		})
	}
}
