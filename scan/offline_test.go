package scan

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/ioc/indicators"
	"guardian/model"
)

func writeOfflineTestFile(t *testing.T, filename, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestRunOfflineMergeAndPolicy(t *testing.T) {
	root := t.TempDir()
	pkg := filepath.Join(root, "evidence")
	dump := filepath.Join(root, "core.raw")
	writeOfflineTestFile(t, dump, "ordinary memory prefix allowed.example remaining data")
	past := time.Now().Add(-5 * time.Minute)
	at := past.Format(time.RFC3339)
	later := past.Add(2 * time.Minute).Format(time.RFC3339)
	fixtures := map[string]string{
		"etc/passwd": "root:x:0:0:root:/root:/bin/bash\nallowed-admin:x:0:0:fixture:/root:/bin/bash\nmark-account:x:1000:1000::/home/mark:/bin/bash\n",
		"var/log/auth.log": strings.Repeat(at+" host sshd[1]: Failed password for root from 203.0.113.2 port 22 ssh2\n", 20) +
			later + " host sshd[1]: Accepted password for root from 203.0.113.2 port 22 ssh2\n",
	}
	var manifest strings.Builder
	manifest.WriteString("Guardian Windows 证据包\n\nSHA256  文件\n")
	for name, content := range fixtures {
		writeOfflineTestFile(t, filepath.Join(pkg, filepath.FromSlash(name)), content)
		fmt.Fprintf(&manifest, "%x  %s\n", sha256.Sum256([]byte(content)), name)
	}
	writeOfflineTestFile(t, filepath.Join(pkg, "MANIFEST.txt"), manifest.String())
	missingEVTX, missingDisk := filepath.Join(root, "missing.evtx"), filepath.Join(root, "missing.raw")
	r := RunOffline(OfflineOptions{
		EVTXPath: missingEVTX, DiskPath: missingDisk, MemDumpPath: dump, EvidencePath: pkg, TimelineDays: 1,
		IOC: indicators.Parse("allowed.example\nmark-account"), Allow: indicators.Parse("allowed.example\nallowed-admin"),
	})
	if len(r.Runtime.Evidence) != 4 || r.Runtime.Kind != model.EnvOffline || r.Host.OS != "" ||
		len(r.Processes) != 0 || r.ToolVersion == "" {
		t.Fatalf("unexpected runtime/host: %+v, %+v", r.Runtime, r.Host)
	}
	if len(r.MemoryAnomalies) != 1 || r.MemoryAnomalies[0].RiskLevel != model.RiskInfo ||
		r.Summary.MemoryAnomalyCount != 1 || r.Summary.FindingCount != len(r.Findings) {
		t.Fatalf("unexpected memory or summary: %+v %+v", r.MemoryAnomalies, r.Summary)
	}
	if len(r.Accounts) != 3 || r.Accounts[1].RiskLevel != model.RiskInfo || r.Accounts[2].RiskLevel != model.RiskHigh ||
		slices.ContainsFunc(r.Findings, func(f model.Finding) bool { return f.Title == "allowed-admin" || f.Title == "ioc" }) ||
		!slices.ContainsFunc(r.Findings, func(f model.Finding) bool { return f.Title == "mark-account" }) {
		t.Fatalf("IOC or whitelist was not reflected: %+v %+v", r.Accounts, r.Findings)
	}
	if !slices.ContainsFunc(r.EventLogs, func(e model.EventLogItem) bool { return e.Channel == "correlation" }) ||
		r.IntrusionPath == nil || len(r.IntrusionPath.Gaps) == 0 || r.Summary.TimelineCount == 0 || r.Summary.TimelineCount != len(r.Timeline) {
		t.Fatalf("missing correlation or timeline: events=%+v timeline=%+v", r.EventLogs, r.Timeline)
	}
	for _, missing := range []string{missingEVTX, missingDisk} {
		if !slices.ContainsFunc(r.Sources, func(s model.SourceStatus) bool { return s.Source == missing && s.Status == model.SourceError }) {
			t.Errorf("missing source error for %s", missing)
		}
	}
	coverage := map[string]model.CoverageItem{}
	for _, c := range r.Coverage {
		coverage[c.Dimension] = c
	}
	if coverage[model.DimProcess].Status != model.CoverageSkipped || coverage[model.DimIntegrity].Status != model.CoverageDone ||
		coverage[model.DimLogAudit].SourceIssues != 1 || coverage[model.DimFileTimeline].SourceIssues != 1 ||
		coverage[model.DimTimeline].Count != len(r.Timeline) {
		t.Fatalf("unexpected coverage: %+v", coverage)
	}
}

func TestRunOfflineEVTXDirectoryCoverage(t *testing.T) {
	root := t.TempDir()
	writeOfflineTestFile(t, filepath.Join(root, "nested", "corrupt.evtx"), "not an EVTX file")
	r := RunOffline(OfflineOptions{EVTXPath: root})
	for _, c := range r.Coverage {
		if c.Dimension == model.DimLogAudit {
			if c.Status != model.CoverageDone || c.SourceIssues != 1 {
				t.Fatalf("directory coverage = %+v, sources = %+v", c, r.Sources)
			}
			return
		}
	}
	t.Fatal("missing log coverage")
}

func TestRunOfflineWithoutInputs(t *testing.T) {
	r := RunOffline(OfflineOptions{})
	if len(r.Sources) != 0 || len(r.Findings) != 0 || r.Summary.HighCount != 0 || len(r.Coverage) == 0 {
		t.Fatalf("unexpected empty result: %+v", r)
	}
	for _, c := range r.Coverage {
		if c.Status != model.CoverageSkipped {
			t.Errorf("unexpected coverage: %+v", c)
		}
	}
}
