package scan

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"guardian/collector/email"
	"guardian/model"
)

func TestEmailPhishTimelineRescan(t *testing.T) {
	rescanStubs(t, 0)
	dir := t.TempDir()

	oldEml := filepath.Join(dir, "old.eml")
	if err := os.WriteFile(oldEml, []byte(
		"From: \"ceo@corp.example\" <evil@bad.xyz>\r\n"+
			"Subject: Old Phish\r\n"+
			"Date: Fri, 10 Jan 2025 10:00:00 +0000\r\n"+
			"Authentication-Results: mx; spf=fail; dmarc=fail\r\n\r\nOld\r\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	recentEml := filepath.Join(dir, "recent.eml")
	if err := os.WriteFile(recentEml, []byte(
		"From: \"ceo@corp.example\" <evil@bad.xyz>\r\n"+
			"Subject: Recent Phish\r\n"+
			"Date: "+time.Now().UTC().Format(time.RFC1123Z)+"\r\n"+
			"Authentication-Results: mx; spf=fail; dmarc=fail\r\n\r\nRecent\r\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	opt := ScanOptions{TimelineDays: 1, EmailPhishPath: dir}
	r := RescanTimelineDims(opt)

	var phish []model.EventLogItem
	for _, item := range r.EventLogs {
		if item.Channel == "Email Phishing" {
			phish = append(phish, item)
		}
	}
	if len(phish) != 1 || phish[0].RiskLevel != model.RiskHigh {
		t.Fatalf("expected 1 recent High phishing finding, got %+v", phish)
	}
	for _, s := range r.Sources {
		if s.Source == recentEml && s.Part == email.PartPhishing && s.Status == model.SourceRead && s.Count == 1 {
			return
		}
	}
	t.Fatalf("rescan did not carry email phishing source status: %+v", r.Sources)
}
