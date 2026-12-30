package shared

import (
	"guardian/model"
	"testing"
)

func dbAssertState(t *testing.T, statuses []model.SourceStatus, name string, state model.SourceState) {
	t.Helper()
	n := 0
	for _, s := range statuses {
		if s.Source == name {
			if s.Status != state {
				t.Errorf("source %q: got %q, want %q", name, s.Status, state)
			}
			n++
		}
	}
	if n != 1 {
		t.Errorf("source %q: got %d status records, want 1", name, n)
	}
}
