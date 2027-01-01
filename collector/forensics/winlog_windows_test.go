package forensics

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
	"guardian/rules"
)

func TestWinEventQueryPowerShellScriptBlock(t *testing.T) {
	if _, err := exec.LookPath("powershell"); err != nil {
		t.Skip("Windows PowerShell is unavailable")
	}
	const fixture = `
function Get-WinEvent($FilterHashtable,$MaxEvents,$ErrorAction) {
    if($FilterHashtable.Id -ne 4104 -or $FilterHashtable.Level -ne 5){ return }
    $text=('x' * 4533) + 'fixture-tail'
    $e=[pscustomobject]@{
        Id=4104; RecordId=1; LogName=$FilterHashtable.LogName; ProviderName='Fixture';
        TimeCreated=[datetime]'2026-01-01'; Message=$text;
        RawXml="<Event><EventData><Data Name='ScriptBlockText'>$text</Data></EventData></Event>"
    }
    $e | Add-Member ScriptMethod ToXml { $this.RawXml }
    $e
}
`
	list, skipped := rules.ParseSigma("tail.yml", []byte(`
title: Long script block
logsource: {product: windows, category: ps_script}
detection:
  selection: {ScriptBlockText|endswith: fixture-tail, Message|endswith: fixture-tail}
  condition: selection
`))
	if len(list) != 1 || len(skipped) != 0 {
		t.Fatalf("rules=%v skipped=%v", list, skipped)
	}
	for _, tc := range []struct {
		name     string
		sigma    bool
		channels []string
	}{
		{"built-in", false, []string{psOperationalChannel}},
		{"Sigma", true, []string{psOperationalChannel, rules.SigmaWindowsPowerShellCore}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, body := winEventQueryScript(0, tc.sigma)
			var results []shared.WinSourceResult[rawWinEvent]
			if err := json.Unmarshal(shared.PSRunJSON(shared.WinSourcePSSupport+fixture+body, 30*time.Second), &results); err != nil {
				t.Fatal(err)
			}
			var channels []string
			for _, result := range results {
				for _, row := range result.Rows {
					channels = append(channels, row.Channel)
					wantLen := 4533 + len("fixture-tail")
					if row.Data[psFieldTextLen] != strconv.Itoa(wantLen) {
						t.Fatalf("%s: missing original script length", row.Channel)
					}
					event := sigmaWindowsEvent(row.Channel, row.Time, row.Msg, row.Provider, row.ID, row.RecordID, row.Data)
					if tc.sigma {
						if len(row.Data[psFieldScriptText]) != wantLen || !list[0].Matches(event) {
							t.Fatalf("%s: Sigma did not match full script and message", row.Channel)
						}
					} else if len(row.Data[psFieldScriptText]) != psScriptTextLimit || len(row.Msg) != 300 {
						t.Fatalf("%s: built-in query did not retain its size limits", row.Channel)
					}
				}
			}
			slices.Sort(channels)
			if !slices.Equal(channels, tc.channels) {
				t.Fatalf("channels = %v, want %v", channels, tc.channels)
			}
		})
	}
}

func TestWindowsTrafficQuotaPreservesSuspiciousCommands(t *testing.T) {
	var events []rawWinEvent
	for i := range 65 {
		events = append(events, rawWinEvent{ID: 4688, Data: map[string]string{
			"CommandLine": fmt.Sprintf("scp export-%d.zip backup@example.com:/archives/", i),
		}})
	}
	events = append(events, rawWinEvent{ID: 4688, Data: map[string]string{"CommandLine": "mimikatz"}})
	got := wlDetectProcCmdline(events)
	if len(got) != 21 || got[0].RiskLevel != model.RiskHigh {
		t.Fatalf("got %d items; missing high-risk command or incorrect traffic cap", len(got))
	}
}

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

func TestWindowsEventLimitsReportIncompleteSources(t *testing.T) {
	events := slices.Repeat([]rawWinEvent{{ID: 7045, Channel: "System"}}, 41)
	events = append(events, rawWinEvent{ID: psEventScriptBlock, Data: map[string]string{
		psFieldScriptText: "Write-Output ok",
		psFieldTextLen:    strconv.Itoa(psScriptTextLimit + 1),
	}})
	for i := range 11 {
		events = append(events, rawWinEvent{ID: 4625, Channel: "Security", Data: map[string]string{
			"IpAddress":      "192.0.2." + strconv.Itoa(i+1),
			"TargetUserName": "operator" + strconv.Itoa(i),
		}})
	}
	tracker := model.NewSourceTracker()
	empty := func() []model.EventLogItem { return nil }
	shared.WithSourceTracker(tracker, func() {
		collectEventLogs(events, empty, empty, empty, func(int) (model.EventLogItem, bool) { return model.EventLogItem{}, false })
	})
	sources := tracker.List()
	if len(sources) != 4 {
		t.Fatalf("want four incomplete sources, got %+v", sources)
	}
	for _, source := range sources {
		if source.Status != model.SourceHitLimit {
			t.Errorf("cap reported without incomplete status: %+v", source)
		}
	}
}

func TestWindowsRDPFindingsLimitReportsPartialCoverage(t *testing.T) {
	const max = 40
	events := make([]rawWinEvent, 0, max+2)
	for i := range max + 1 {
		events = append(events, rawWinEvent{ID: 4624, Channel: "Security", Data: map[string]string{
			"LogonType": "10", "TargetUserName": "operator" + strconv.Itoa(i),
		}})
	}
	events = slices.Insert(events, max, events[0])
	for _, tc := range []struct {
		name   string
		events []rawWinEvent
		status string
	}{
		{"exact limit plus duplicate", events[:max+1], model.CoverageDone},
		{"one finding omitted", events, model.CoveragePartial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tracker := model.NewSourceTracker()
			empty := func() []model.EventLogItem { return nil }
			res := model.ScanResult{}
			shared.WithSourceTracker(tracker, func() {
				res.EventLogs = collectEventLogs(tc.events, empty, empty, empty, func(int) (model.EventLogItem, bool) {
					return model.EventLogItem{}, false
				})
			})
			rdpCount := 0
			for _, ev := range res.EventLogs {
				if ev.Category == "RDP 远程登录" {
					rdpCount++
				}
			}
			if rdpCount != max {
				t.Fatalf("kept %d RDP findings, want %d (total=%d)", rdpCount, max, len(res.EventLogs))
			}
			res.Sources = tracker.List()
			if tc.status == model.CoveragePartial {
				if len(res.Sources) != 1 || res.Sources[0].Status != model.SourceHitLimit ||
					res.Sources[0].Source != "RDP 远程登录" || res.Sources[0].Count != max {
					t.Fatalf("unexpected RDP source limit: %+v", res.Sources)
				}
			} else if len(res.Sources) != 0 {
				t.Fatalf("reported an RDP limit without omitting a finding: %+v", res.Sources)
			}
			for _, row := range model.BuildCoverage("windows", &res, nil, nil) {
				if row.Dimension == model.DimLogAudit {
					if row.Status != tc.status || row.Count != len(res.EventLogs) {
						t.Fatalf("unexpected log audit coverage: %+v", row)
					}
					return
				}
			}
			t.Fatal("missing log audit coverage")
		})
	}
}

func TestCollectEventLogsPowerShellFragmentBudgetWithFullText(t *testing.T) {
	const signature = "VirtualAlloc"
	events := []rawWinEvent{
		{ID: psEventScriptBlock, Channel: psOperationalChannel, Data: map[string]string{
			psFieldBlockID: "fixture", psFieldMsgNum: "2", psFieldMsgTotal: "2",
			psFieldScriptText: signature,
		}},
		{ID: psEventScriptBlock, Channel: psOperationalChannel, Data: map[string]string{
			psFieldBlockID: "fixture", psFieldMsgNum: "1", psFieldMsgTotal: "2",
			psFieldScriptText: strings.Repeat("x", psScriptMergedLimit+1),
		}},
	}
	empty := func() []model.EventLogItem { return nil }
	items := collectEventLogs(events, empty, empty, empty, func(int) (model.EventLogItem, bool) {
		return model.EventLogItem{}, false
	})
	if len(items) != 1 || !strings.Contains(strings.Join(items[0].RiskReasons, " "), "T1055") {
		t.Fatalf("built-in detector missed the signature in the later fragment: %+v", items)
	}
	if len(events[1].Data[psFieldScriptText]) != psScriptMergedLimit+1 {
		t.Fatal("built-in detector mutated the full event")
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
