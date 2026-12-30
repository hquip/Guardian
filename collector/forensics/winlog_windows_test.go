package forensics

import (
	"encoding/json"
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
