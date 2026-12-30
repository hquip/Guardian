package forensics_test

import (
	"testing"

	"guardian/collector/forensics"
	"guardian/model"
	"guardian/scan"
)

func TestCollectCorrelationsWindowsBackupOperatorsSID(t *testing.T) {
	failure := model.EventLogItem{Channel: "Security", EventID: 4625, Time: "2026-01-01 09:00:00", RiskScore: 50}
	group := forensics.RawWinEventFixture{Channel: "Security", ID: 4732, Time: "2026-01-01 09:10:00",
		Data: map[string]string{"TargetSid": "S-1-5-32-551", "TargetUserName": "Opérateurs de sauvegarde"}}
	r := model.ScanResult{Host: model.HostInfo{OS: "windows"}, EventLogs: append([]model.EventLogItem{failure}, forensics.DetectAdminGroupAddFixture([]forensics.RawWinEventFixture{group})...)}
	if got := scan.CollectCorrelations(&r); len(got) != 1 ||
		got[0].Category != "Windows 疑似爆破后建立后门账号" || got[0].RiskLevel != model.RiskHigh {
		t.Fatalf("want a high-risk correlation for Backup Operators membership by SID, got %+v", got)
	}
}
