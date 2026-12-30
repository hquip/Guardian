package forensics

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"guardian/model"
)

func TestWindowsFileTimelineRequiresStrongEvidenceForHigh(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name string
		age  time.Duration
		want model.RiskLevel
	}{
		{"shellIntegration.ps1", time.Hour, model.RiskMedium},
		{"sample.exe", 365 * 24 * time.Hour, model.RiskMedium},
		{"sample.exe", -365 * 24 * time.Hour, model.RiskHigh},
	} {
		t.Run(tc.name+tc.age.String(), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tc.name)
			if err := os.WriteFile(path, []byte("benign fixture"), 0600); err != nil {
				t.Fatal(err)
			}
			stamp := now.Add(-tc.age)
			if err := os.Chtimes(path, stamp, stamp); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			item, ok := ScoreTimelineFile(path, info, now, now.Add(-7*24*time.Hour), map[string]string{})
			if !ok || item.RiskLevel != tc.want {
				t.Fatalf("want %s finding, got %+v (ok=%v)", tc.want, item, ok)
			}
			if tc.age > 7*24*time.Hour && (!item.Timestomp || item.TrustUnix == 0) {
				t.Fatalf("backdated file lost timestamp evidence: %+v", item)
			}
		})
	}
}
