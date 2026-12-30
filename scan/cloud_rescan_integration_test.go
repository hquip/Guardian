package scan

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/collector/cloud"
	"guardian/model"
)

func putCloudAuditTestFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	var data = []byte(body)
	if strings.HasSuffix(name, ".gz") {
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		if _, err := writer.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		data = compressed.Bytes()
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCloudAuditTimelineRescan(t *testing.T) {
	rescanStubs(t, 0)
	dir := t.TempDir()
	log := putCloudAuditTestFile(t, dir, "audit.json", `{"Records":[{"eventName":"CreateUser","eventTime":"2025-01-10T10:11:12Z"},
		{"eventName":"DeleteTrail","eventTime":"`+time.Now().UTC().Format(time.RFC3339)+`"}]}`)
	opt := ScanOptions{TimelineDays: 1, CloudAuditPath: log}
	r := RescanTimelineDims(opt)
	var auditItems []model.EventLogItem
	for _, item := range r.EventLogs {
		if item.Channel == "AWS CloudTrail" {
			auditItems = append(auditItems, item)
		}
	}
	if len(auditItems) != 1 || auditItems[0].Category != "DeleteTrail" {
		t.Fatalf("unexpected audit events after date-filtered rescan: %+v", auditItems)
	}
	for _, s := range r.Sources {
		if s.Source == log && s.Part == cloud.PartAudit && s.Status == model.SourceRead && s.Count == 1 {
			return
		}
	}
	t.Fatal("rescan did not carry cloud audit source status")
}

func TestCloudOfficeAuditTimelineRescan(t *testing.T) {
	rescanStubs(t, 0)
	log := putCloudAuditTestFile(t, t.TempDir(), "office.json", `{"value":[
		{"activityDisplayName":"Add member to role","activityDateTime":"2025-01-10T10:11:12Z"},
		{"activityDisplayName":"Delete conditional access policy","activityDateTime":"`+time.Now().UTC().Format(time.RFC3339)+`"}
	]}`)
	opt := ScanOptions{TimelineDays: 1, CloudOfficeAuditPath: log}
	got := RescanTimelineDims(opt)
	var officeItems []model.EventLogItem
	for _, item := range got.EventLogs {
		if item.Channel == "M365 / Entra ID" {
			officeItems = append(officeItems, item)
		}
	}
	if len(officeItems) != 1 || officeItems[0].Category != "Delete conditional access policy" {
		t.Fatalf("unexpected date-filtered rescan events: %+v", got.EventLogs)
	}
	found := false
	for _, s := range got.Sources {
		if s.Source == log && s.Part == cloud.PartOfficeAudit && s.Status == model.SourceRead && s.Count == 2 {
			found = true
		}
	}
	if !found {
		t.Fatalf("rescan did not carry office audit source status: %+v", got.Sources)
	}
	opt.SkipEventLogs = true
	got = RescanTimelineDims(opt)
	if len(got.EventLogs) != 0 {
		t.Fatalf("skipped log audit emitted events: %+v", got.EventLogs)
	}
	for _, s := range got.Sources {
		if s.Part == cloud.PartOfficeAudit {
			t.Fatalf("skipped log audit still read the office export: %+v", s)
		}
	}
}
