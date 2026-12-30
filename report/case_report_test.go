package report

import (
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"guardian/model"
)

func TestCaseReports_HTMLJSONCSV(t *testing.T) {
	c := model.CaseCorrelation{
		GeneratedAt: "2026-12-30 12:00:00",
		ToolVersion: "test",
		WindowHours: 24,
		Hosts: []model.CaseHost{
			{
				ID:        "H1",
				Hostname:  "web-<script>alert(1)</script>",
				OS:        "linux",
				Platform:  "ubuntu",
				LocalIPs:  []string{"10.0.1.10"},
				HighCount: 2,
				Role:      model.CaseRoleEntry,
				RoleLabel: "入口候选",
			},
			{
				ID:          "H2",
				Hostname:    "dc-01",
				OS:          "windows",
				Platform:    "Windows Server 2022",
				LocalIPs:    []string{"10.0.1.30"},
				MediumCount: 1,
				Role:        model.CaseRoleTarget,
				RoleLabel:   "横向目标",
				Coverage:    model.CaseHostCoverage{IncompleteSources: 3},
			},
		},
		LateralEdges: []model.LateralEdge{
			{
				ID:           "E1",
				FromID:       "EXT:203.0.113.55",
				FromLabel:    "203.0.113.55",
				FromExternal: true,
				ToID:         "H1",
				ToLabel:      "web-<script>alert(1)</script>",
				Technique:    "Web攻击",
				Confidence:   model.PathEvidenced,
				RiskLevel:    model.RiskHigh,
				Reason:       "Web 访问日志记录高危攻击",
			},
			{
				ID:         "E2",
				FromID:     "H1",
				FromLabel:  "web-<script>alert(1)</script>",
				ToID:       "H2",
				ToLabel:    "dc-01",
				Technique:  "SMB",
				Confidence: model.PathInferred,
				RiskLevel:  model.RiskMedium,
				Reason:     "仅源主机命令提及目标",
			},
		},
		LateralChains: []model.LateralChain{
			{
				ID:         "C1",
				NodeIDs:    []string{"EXT:203.0.113.55", "H1", "H2"},
				NodeLabels: []string{"203.0.113.55", "web-<script>alert(1)</script>", "dc-01"},
				EdgeIDs:    []string{"E1", "E2"},
				Confidence: model.PathInferred,
				RiskLevel:  model.RiskHigh,
				Summary:    "203.0.113.55 → web-01 → dc-01",
			},
		},
		SharedIndicators: []model.SharedIndicator{
			{
				Kind:      model.IndicatorPasswordSpray,
				KindLabel: "跨主机密码喷洒/撞库",
				Value:     "198.51.100.9",
				HostIDs:   []string{"H1", "H2"},
				Hostnames: []string{"web-01", "dc-01"},
				RiskLevel: model.RiskHigh,
				Count:     4,
				Detail:    "在 2 台主机中共出现 4 次",
			},
		},
		UnscannedPeers: []model.UnscannedPeer{
			{
				IP:                "10.0.1.99",
				Ports:             []uint32{445},
				Protocols:         []string{"SMB"},
				SeenFromHostIDs:   []string{"H1"},
				SeenFromHostnames: []string{"web-01"},
				Direction:         "outbound",
				RiskLevel:         model.RiskMedium,
				Reason:            "发现出站 SMB 连接",
			},
		},
		Timeline: []model.CaseTimelineEvent{
			{
				Time:            "2026-12-30 10:00:00",
				Unix:            1798624800,
				HostID:          "H1",
				Hostname:        "web-01",
				Kind:            "Web攻击",
				Summary:         "203.0.113.55",
				Detail:          "/shell.jsp",
				RiskLevel:       model.RiskHigh,
				CorrelationTags: []string{"横向:E1"},
			},
		},
		Gaps: []model.CaseGap{
			{Scope: "host_coverage", HostID: "H2", Hostname: "dc-01", Reason: "3 个采集源未完整读取", Impact: "可能遗漏入站日志"},
		},
		Summary: model.CaseSummary{
			HostCount:            2,
			TotalHigh:            2,
			TotalMedium:          1,
			LateralEdgeCount:     2,
			EvidencedEdgeCount:   1,
			LateralChainCount:    1,
			SharedIndicatorCount: 1,
			PasswordSprayCount:   1,
			UnscannedPeerCount:   1,
			TimelineCount:        1,
			GapCount:             1,
			WindowStart:          "2026-12-30 10:00:00",
			WindowEnd:            "2026-12-30 10:00:00",
			Narrative:            "测试叙事。",
		},
	}

	// HTML
	htmlBytes, err := CaseHTML(c)
	if err != nil {
		t.Fatalf("CaseHTML failed: %v", err)
	}
	htmlStr := string(htmlBytes)
	if !strings.Contains(htmlStr, "<svg ") {
		t.Errorf("expected SVG diagram in HTML report")
	}
	if !strings.Contains(htmlStr, `stroke-dasharray="6 4"`) {
		t.Errorf("expected dashed stroke for inferred edge in SVG")
	}
	if strings.Contains(htmlStr, "<script>alert(1)</script>") {
		t.Errorf("HTML report failed to escape script tag in hostname")
	}
	if !strings.Contains(htmlStr, "10.0.1.99") || !strings.Contains(htmlStr, "跨主机密码喷洒/撞库") {
		t.Errorf("HTML report missing unscanned peer or shared indicator")
	}

	// JSON
	jsonBytes, err := CaseJSON(c)
	if err != nil {
		t.Fatalf("CaseJSON failed: %v", err)
	}
	var decoded model.CaseCorrelation
	if err := json.Unmarshal(jsonBytes, &decoded); err != nil {
		t.Fatalf("CaseJSON roundtrip failed: %v", err)
	}
	if decoded.Summary.HostCount != 2 || len(decoded.LateralEdges) != 2 {
		t.Errorf("decoded JSON mismatch: %+v", decoded.Summary)
	}

	// CSV
	csvBytes, err := CaseCSV(c)
	if err != nil {
		t.Fatalf("CaseCSV failed: %v", err)
	}
	rows, err := csv.NewReader(strings.NewReader(string(csvBytes))).ReadAll()
	if err != nil {
		t.Fatalf("CaseCSV parse failed: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("CSV rows = %d, want 2 (header + 1 event)", len(rows))
	}
	if rows[1][0] != "H1" || rows[1][8] != "横向:E1" {
		t.Errorf("unexpected CSV row: %+v", rows[1])
	}
}

func TestCaseCSV_NeutralizesSpreadsheetFormulas(t *testing.T) {
	c := model.CaseCorrelation{
		Timeline: []model.CaseTimelineEvent{
			{
				Time:            "2026-12-30 10:00:00",
				Unix:            1798624800,
				HostID:          "H1",
				Hostname:        "=cmd|'/C calc'!A0",
				Kind:            "+Web",
				Summary:         "  -2+3",
				Detail:          "@SUM(1+1)",
				RiskLevel:       model.RiskHigh,
				CorrelationTags: []string{"\t=HYPERLINK(\"http://evil\")"},
			},
			{
				Time:      "2026-12-30 10:01:00",
				Unix:      1798624860,
				HostID:    "H2",
				Hostname:  "clean-01",
				Kind:      "登录",
				Summary:   "normal summary",
				Detail:    "\r=1+1",
				RiskLevel: model.RiskLow,
			},
		},
	}
	csvBytes, err := CaseCSV(c)
	if err != nil {
		t.Fatalf("CaseCSV failed: %v", err)
	}
	rows, err := csv.NewReader(strings.NewReader(string(csvBytes))).ReadAll()
	if err != nil {
		t.Fatalf("CaseCSV parse failed: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("CSV rows = %d, want 3", len(rows))
	}
	for _, cell := range []string{rows[1][1], rows[1][4], rows[1][6], rows[1][7], rows[1][8], rows[2][7]} {
		if !strings.HasPrefix(cell, "'") {
			t.Errorf("expected formula-like cell to be prefixed with single quote, got %q", cell)
		}
	}
	if rows[2][1] != "clean-01" || rows[2][6] != "normal summary" {
		t.Errorf("non-formula cells should remain unchanged, got hostname=%q summary=%q", rows[2][1], rows[2][6])
	}
}
