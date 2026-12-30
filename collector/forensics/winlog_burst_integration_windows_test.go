//go:build windows

package forensics_test

import (
	"testing"

	"guardian/collector/forensics"
	"guardian/model"
	"guardian/scan"
)

func TestCollectEventLogsCorrelatesBurstBeforeSuccessfulLogin(t *testing.T) {
	data := map[string]string{"TargetUserName": "user", "IpAddress": "192.0.2.10", "LogonType": "3"}
	raw := make([]forensics.RawWinEventFixture, 0, 7)
	for i, stamp := range []string{"09:07:00", "09:00:00", "08:59:00", "08:58:00", "08:57:00", "08:56:00", "08:55:00"} {
		id := 4625
		if i == 1 {
			id = 4624
		}
		raw = append(raw, forensics.RawWinEventFixture{ID: id, Channel: "Security", Data: data, Time: "2026-01-01 " + stamp})
	}
	empty := func() []model.EventLogItem { return nil }
	items := forensics.CollectEventLogsFixture(raw, empty, empty, empty, func(int) (model.EventLogItem, bool) { return model.EventLogItem{}, false })
	alerts := scan.CollectCorrelations(&model.ScanResult{Host: model.HostInfo{OS: "windows"}, EventLogs: items})
	if len(alerts) != 1 || alerts[0].RiskLevel != model.RiskHigh {
		t.Fatalf("expected one high-confidence correlation, got %+v", alerts)
	}
}
