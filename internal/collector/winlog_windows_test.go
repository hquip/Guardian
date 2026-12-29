package collector

import (
	"slices"
	"testing"
)

func TestCollectEventLogsRunsIndependentChecks(t *testing.T) {
	tests := []struct {
		name string
		raw  []rawWinEvent
		want []string
	}{
		{"missing query result", nil, []string{"Extended", "USB", "Recycle Bin", "Logging notice"}},
		{"empty query result", []rawWinEvent{}, []string{"Extended", "USB", "Recycle Bin", "Logging notice"}},
		{"logged event", []rawWinEvent{{ID: 1102, Channel: "Security"}}, []string{"Security", "Extended", "USB", "Recycle Bin", "Logging notice"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			items := collectEventLogs(tt.raw,
				func() []EventLogItem { return []EventLogItem{{Channel: "Extended"}} },
				func() []EventLogItem { return []EventLogItem{{Channel: "USB"}} },
				func() []EventLogItem { return []EventLogItem{{Channel: "Recycle Bin"}} },
				func(found int) (EventLogItem, bool) {
					if found != 0 {
						t.Errorf("found %d script blocks, want 0", found)
					}
					return EventLogItem{Channel: "Logging notice"}, true
				})
			var channels []string
			for _, item := range items {
				channels = append(channels, item.Channel)
			}
			if !slices.Equal(channels, tt.want) {
				t.Fatalf("channels = %v, want %v", channels, tt.want)
			}
		})
	}
}

func TestCollectEventLogsNoFindings(t *testing.T) {
	empty := func() []EventLogItem { return nil }
	items := collectEventLogs(nil, empty, empty, empty, func(int) (EventLogItem, bool) { return EventLogItem{}, false })
	if items == nil || len(items) != 0 {
		t.Fatalf("want a non-nil empty slice, got %#v", items)
	}
}
