package scan

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"guardian/collector/forensics"
	"guardian/collector/shared"
	"guardian/model"
)

func TestAuditFindingTimePreservesTimelineInstant(t *testing.T) {
	at := time.Date(2026, 8, 20, 3, 0, 0, 0, time.FixedZone("UTC+08", 8*60*60))
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "audit.log"), []byte(`type=EXECVE msg=audit(1787166000.000:1): argc=2 a0="curl" a1="https://example.invalid"`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	findings := forensics.AuditLogFindings(forensics.ReadAuditEvents(dir, time.Time{}, model.SourceScope{}), model.SourceScope{})
	at = at.In(time.Local)
	if len(findings) != 1 || findings[0].Time != at.Format(time.RFC3339) {
		t.Fatalf("unexpected findings: %+v", findings)
	}
	timeline := BuildTimeline(&model.ScanResult{EventLogs: findings})
	if len(timeline) != 1 || timeline[0].Unix != at.Unix() {
		t.Fatalf("timeline = %+v, want Unix time %d", timeline, at.Unix())
	}
}

func TestAuditAccountCreationAttribution(t *testing.T) {
	dir := t.TempDir()
	data := `type=ADD_USER msg=audit(1700000000.125:44): pid=42 uid=0 auid=1000 msg='op=add-user acct="operator" exe="/usr/sbin/useradd" addr=203.0.113.9 res=success'` + "\n" +
		`type=ADD_USER msg=audit(1700000001.125:45): pid=43 uid=0 auid=1000 msg='op=add-user acct="other" exe="/usr/sbin/useradd" addr=203.0.113.9 res=failed'` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "audit.log"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	got := forensics.AuditLogFindings(forensics.ReadAuditEvents(dir, time.Time{}, model.SourceScope{}), model.SourceScope{})
	if len(got) != 1 || got[0].Category != "新建用户" {
		t.Fatalf("unexpected findings: %+v", got)
	}
	if at, ok := shared.ParseFlexTime(got[0].Time); !ok || !at.Equal(time.Unix(1700000000, 125_000_000)) {
		t.Fatalf("audit finding lost its timestamp precision: %q", got[0].Time)
	}
	creator := accountCreator(got[0].Detail)
	if creator.auid != "1000" || creator.ip.String() != "203.0.113.9" || creator.actor != "" {
		t.Fatalf("incorrect audit attribution: %+v", creator)
	}
}

func TestSortLinuxEventLogsPreservesFractionalOrder(t *testing.T) {
	for _, offset := range []string{"Z", "+08:00"} {
		whole := "2026-08-20T03:00:00" + offset
		fraction := "2026-08-20T03:00:00.125" + offset
		events := []model.EventLogItem{
			{Time: whole, RiskScore: 40},
			{Time: fraction, RiskScore: 40},
			{Time: "", RiskScore: 40},
			{Time: whole, RiskScore: 90},
		}
		forensics.SortLinuxEventLogs(events)
		if events[0].RiskScore != 90 || events[1].Time != fraction || events[2].Time != whole || events[3].Time != "" {
			t.Fatalf("unexpected event order: %+v", events)
		}
	}
}
