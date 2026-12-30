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

func TestWindowsAccountAuditContext(t *testing.T) {
	empty := func() []EventLogItem { return nil }
	for _, tc := range []struct {
		name string
		id   int
		data map[string]string
		want RiskLevel
	}{
		{"system creates account", 4720, map[string]string{"SubjectUserSid": "S-1-5-18"}, RiskMedium},
		{"operator creates account", 4720, map[string]string{"SubjectUserSid": "S-1-5-21-1-2-3-1000"}, RiskHigh},
		{"system provisioning administrators", 4732, map[string]string{"SubjectUserSid": "S-1-5-18", "TargetSid": "S-1-5-32-544"}, RiskMedium},
		{"operator escalates to administrators", 4732, map[string]string{"TargetSid": "S-1-5-32-544"}, RiskHigh},
		{"ordinary security group", 4728, map[string]string{"TargetSid": "S-1-5-21-1-2-3-513"}, RiskMedium},
		{"domain administrators", 4728, map[string]string{"TargetSid": "S-1-5-21-1-2-3-512"}, RiskHigh},
		{"ordinary token with debug privilege", 4672, map[string]string{"SubjectUserName": "operator", "PrivilegeList": "SeDebugPrivilege"}, RiskMedium},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := collectEventLogs([]rawWinEvent{{ID: tc.id, Channel: "Security", Data: tc.data}}, empty, empty, empty,
				func(int) (EventLogItem, bool) { return EventLogItem{}, false })
			if len(got) != 1 || got[0].RiskLevel != tc.want {
				t.Fatalf("want one %s event, got %+v", tc.want, got)
			}
		})
	}
}

func TestCollectEventLogsCorrelatesBurstBeforeSuccessfulLogin(t *testing.T) {
	data := map[string]string{"TargetUserName": "user", "IpAddress": "192.0.2.10", "LogonType": "3"}
	raw := make([]rawWinEvent, 0, 7)
	for i, stamp := range []string{"09:07:00", "09:00:00", "08:59:00", "08:58:00", "08:57:00", "08:56:00", "08:55:00"} {
		id := 4625
		if i == 1 {
			id = 4624
		}
		raw = append(raw, rawWinEvent{ID: id, Channel: "Security", Data: data, Time: "2026-01-01 " + stamp})
	}
	empty := func() []EventLogItem { return nil }
	items := collectEventLogs(raw, empty, empty, empty, func(int) (EventLogItem, bool) { return EventLogItem{}, false })
	alerts := CollectCorrelations(&ScanResult{Host: HostInfo{OS: "windows"}, EventLogs: items})
	if len(alerts) != 1 || alerts[0].RiskLevel != RiskHigh {
		t.Fatalf("expected one high-confidence correlation, got %+v", alerts)
	}
}
