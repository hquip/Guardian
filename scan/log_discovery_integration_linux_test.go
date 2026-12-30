package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/collector/forensics"
	"guardian/model"
)

func TestScanAllWithExtraLogDirs(t *testing.T) {
	dir := t.TempDir()
	write := func(name, value string, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(value), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	stamp := time.Now().UTC().Format(time.RFC3339)
	app := write("application.log", stamp+" WARN request included /etc/passwd\n", 0600)
	old := write("expired.log", time.Now().AddDate(0, 0, -14).UTC().Format(time.RFC3339)+" ERROR request included /etc/passwd\n", 0600)
	unknown := write("unknown.log", "unrecognized\n", 0600)
	denied := write("denied.log", "INFO inaccessible\n", 0000)
	missing := filepath.Join(dir, "missing")
	opt := ScanOptions{
		LogDirs: []string{dir, missing}, TimelineDays: 1,
		SkipAccounts: true, SkipPersistence: true, SkipProcess: true, SkipNetwork: true,
		SkipFileTimeline: true, SkipWebLog: true, SkipCmdHistory: true, SkipIntegrity: true, SkipRules: true,
	}
	result := ScanAllWith(opt)
	fresh := RescanTimelineDims(opt)
	want := map[string]model.SourceState{app: model.SourceRead, old: model.SourceRead, unknown: model.SourceUnsupported, missing: model.SourceNotFound}
	if _, err := os.ReadFile(denied); os.IsPermission(err) {
		want[denied] = model.SourceNoPermission
	}
	for _, scan := range []struct {
		name    string
		events  []model.EventLogItem
		sources []model.SourceStatus
	}{
		{"full", result.EventLogs, result.Sources},
		{"refresh", fresh.EventLogs, fresh.Sources},
	} {
		t.Run(scan.name, func(t *testing.T) {
			found := false
			for _, e := range scan.events {
				if e.Channel == app && e.Category == "可疑日志特征" && e.RiskScore < 60 {
					found = true
				}
				if e.Channel == old {
					t.Errorf("reported an event outside the scan window: %+v", e)
				}
			}
			if !found {
				t.Error("custom application finding missing")
			}
			got := map[string]model.SourceStatus{}
			for _, s := range scan.sources {
				if s.Dimension == model.DimLogAudit && s.Part == forensics.PartLogDiscovery {
					got[s.Source] = s
				}
			}
			for path, state := range want {
				if got[path].Status != state || !strings.Contains(got[path].Detail, "-log-dir") {
					t.Errorf("%s: got %+v, want %s", path, got[path], state)
				}
			}
		})
	}
}
