package forensics

import (
	"slices"
	"strings"
	"testing"

	"guardian/collector/shared"
	"guardian/model"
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
				func() []model.EventLogItem { return []model.EventLogItem{{Channel: "Extended"}} },
				func() []model.EventLogItem { return []model.EventLogItem{{Channel: "USB"}} },
				func() []model.EventLogItem { return []model.EventLogItem{{Channel: "Recycle Bin"}} },
				func(found int) (model.EventLogItem, bool) {
					if found != 0 {
						t.Errorf("found %d script blocks, want 0", found)
					}
					return model.EventLogItem{Channel: "Logging notice"}, true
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
	empty := func() []model.EventLogItem { return nil }
	items := collectEventLogs(nil, empty, empty, empty, func(int) (model.EventLogItem, bool) { return model.EventLogItem{}, false })
	if items == nil || len(items) != 0 {
		t.Fatalf("want a non-nil empty slice, got %#v", items)
	}
}

func TestWindowsLateralEventDetails(t *testing.T) {
	msg := strings.Repeat("x", 300)
	empty := func() []model.EventLogItem { return nil }
	for _, tc := range []struct {
		name, channel string
		id            int
		data          map[string]string
		prefix        string
		account, ip   string
	}{
		{"share access", "Security", 5140,
			map[string]string{"ShareName": `\\*\ADMIN$`, "SubjectUserName": "Admin", "IpAddress": "::ffff:192.0.2.10"},
			`来源IP=192.0.2.10；共享=\\*\ADMIN$；登录账号=Admin；`, "admin", "192.0.2.10"},
		{"share object access", "Security", 5145,
			map[string]string{"ShareName": `\\*\C$`, "RelativeTargetName": `logs\file.txt`, "SubjectUserName": "Reader", "IpAddress": "2001:db8::20"},
			`来源IP=2001:db8::20；共享=\\*\C$；登录账号=Reader；相对目标=logs\file.txt；`, "reader", "2001:db8::20"},
		{"share access without source", "Security", 5140,
			map[string]string{"ShareName": `\\*\ADMIN$`, "IpAddress": "-"},
			`来源IP=；共享=\\*\ADMIN$；登录账号=；`, "", ""},
		{"explicit credentials", "Security", 4648,
			map[string]string{"TargetServerName": "remote.example.test", "TargetUserName": "TargetUser", "SubjectUserName": "Operator"},
			"目标主机=remote.example.test；目标账号=TargetUser；发起者=Operator；", "", ""},
		{"local explicit credentials are filtered", "Security", 4648,
			map[string]string{"TargetServerName": "localhost"}, "", "", ""},
		{"service installation", "System", 7045,
			map[string]string{"ServiceName": "LabService", "ImagePath": `C:\Example\service.exe`, "AccountName": "LocalSystem"},
			`服务名=LabService；路径=C:\Example\service.exe；账号=LocalSystem；`, "", ""},
		{"service installation without XML fields", "System", 7045, nil,
			"服务名=；路径=；账号=；", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := collectEventLogs([]rawWinEvent{{ID: tc.id, Channel: tc.channel, Data: tc.data, Msg: msg}}, empty, empty, empty,
				func(int) (model.EventLogItem, bool) { return model.EventLogItem{}, false })
			if tc.prefix == "" {
				if len(got) != 0 {
					t.Fatalf("want no event, got %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].EventID != tc.id || got[0].Detail != tc.prefix+msg {
				t.Fatalf("want event %d with detail prefix %q, got %+v", tc.id, tc.prefix, got)
			}
			account, addr := shared.WinLogonIdentity(got[0].Detail)
			if account != tc.account || addr.IsValid() != (tc.ip != "") || addr.IsValid() && addr.String() != tc.ip {
				t.Errorf("parsed account=%q address=%s, want %q %q", account, addr, tc.account, tc.ip)
			}
		})
	}
}

func TestWindowsAccountAuditContext(t *testing.T) {
	empty := func() []model.EventLogItem { return nil }
	for _, tc := range []struct {
		name string
		id   int
		data map[string]string
		want model.RiskLevel
	}{
		{"system creates account", 4720, map[string]string{"SubjectUserSid": "S-1-5-18"}, model.RiskMedium},
		{"operator creates account", 4720, map[string]string{"SubjectUserSid": "S-1-5-21-1-2-3-1000"}, model.RiskHigh},
		{"system provisioning administrators", 4732, map[string]string{"SubjectUserSid": "S-1-5-18", "TargetSid": "S-1-5-32-544"}, model.RiskMedium},
		{"operator escalates to administrators", 4732, map[string]string{"TargetSid": "S-1-5-32-544"}, model.RiskHigh},
		{"ordinary security group", 4728, map[string]string{"TargetSid": "S-1-5-21-1-2-3-513"}, model.RiskMedium},
		{"domain administrators", 4728, map[string]string{"TargetSid": "S-1-5-21-1-2-3-512"}, model.RiskHigh},
		{"ordinary token with debug privilege", 4672, map[string]string{"SubjectUserName": "operator", "PrivilegeList": "SeDebugPrivilege"}, model.RiskMedium},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := collectEventLogs([]rawWinEvent{{ID: tc.id, Channel: "Security", Data: tc.data}}, empty, empty, empty,
				func(int) (model.EventLogItem, bool) { return model.EventLogItem{}, false })
			if len(got) != 1 || got[0].RiskLevel != tc.want {
				t.Fatalf("want one %s event, got %+v", tc.want, got)
			}
		})
	}
}
