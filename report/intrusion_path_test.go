package report

import (
	"strings"
	"testing"

	"guardian/model"
)

func TestIntrusionPathReports(t *testing.T) {
	g := &model.IntrusionPathGraph{
		Nodes: []model.PathNode{
			{ID: "N1", Stage: model.PathEntry, Label: "<script>alert(1)</script>", Evidence: []model.PathEvidence{{Source: "access.log", Detail: "request sample"}}},
			{ID: "N2", Stage: model.PathPayload},
			{ID: "N3", Stage: model.PathExecution},
			{ID: "N4", Stage: model.PathExecution, Label: "unlinked observation"},
		},
		Edges: []model.PathEdge{
			{From: "N1", To: "N2", Label: "有证据", Confidence: model.PathEvidenced, Reason: "filename match"},
			{From: "N2", To: "N3", Label: "推测", Confidence: model.PathInferred, Reason: "time window"},
			{From: "N4", To: "N3", Label: "进程谱系", Confidence: model.PathEvidenced, Reason: "parent context", Context: true},
		},
		Chains: []model.IntrusionChain{{NodeIDs: []string{"N1", "N2", "N3"}}},
		Gaps: []model.PathGap{
			{Stage: model.PathPersistence, StageLabel: "持久化", MissingSources: []string{"denied.log"}, Impact: "cannot verify"},
			{Stage: model.PathImpact, StageLabel: "外联", Reason: "no matching observation"},
		},
	}
	for name, render := range map[string]func(model.ScanResult) ([]byte, error){"scan": HTML, "recovery": RecoveryHTML} {
		t.Run(name, func(t *testing.T) {
			b, err := render(model.ScanResult{IntrusionPath: g})
			if err != nil {
				t.Fatal(err)
			}
			html := string(b)
			for _, want := range []string{"入侵路径还原", "<svg", "marker-end=", "有证据", "推测",
				"N1 → N2 → N3", "request sample", "filename match", "time window", "denied.log",
				"#e05a56", "#d29228", "no matching observation", "&lt;script&gt;", "未纳入路径的线索",
				"parent context", "unlinked observation"} {
				if !strings.Contains(html, want) {
					t.Errorf("missing %q", want)
				}
			}
			if strings.Count(html, `stroke-dasharray="6 4"`) != 1 || strings.Contains(html, "<script>alert(1)</script>") ||
				strings.Contains(html, "ZgotmplZ") || strings.Contains(html, "<title>N4") {
				t.Error("incorrect SVG edge styling or escaping")
			}
			gapOnly, err := render(model.ScanResult{IntrusionPath: &model.IntrusionPathGraph{Gaps: g.Gaps}})
			if err != nil || !strings.Contains(string(gapOnly), "denied.log") || strings.Contains(string(gapOnly), "<svg") {
				t.Errorf("gap-only report: %v", err)
			}
			empty, err := render(model.ScanResult{})
			if err != nil || !strings.Contains(string(empty), "暂无路径还原数据") {
				t.Errorf("absent path report: %v", err)
			}
		})
	}
}

func TestIntrusionPathDiagramPrioritizesMultiStageRoutes(t *testing.T) {
	graph := &model.IntrusionPathGraph{
		Nodes: []model.PathNode{
			{ID: "unrelated", Stage: model.PathExecution}, {ID: "other", Stage: model.PathExecution},
			{ID: "entry", Stage: model.PathEntry}, {ID: "payload", Stage: model.PathPayload},
			{ID: "process", Stage: model.PathExecution}, {ID: "persistence", Stage: model.PathPersistence},
			{ID: "connection", Stage: model.PathImpact},
		},
		Chains: []model.IntrusionChain{
			{NodeIDs: []string{"unrelated", "other"}},
			{NodeIDs: []string{"entry", "payload", "process", "persistence"}},
			{NodeIDs: []string{"entry", "payload", "process", "connection"}},
		},
		Edges: []model.PathEdge{{From: "process", To: "connection"}},
	}
	layout := layoutIntrusionPath(graph)
	row := make(map[string]int)
	for _, n := range layout.Nodes {
		row[n.ID] = n.Y
	}
	if row["process"] != row["entry"] || row["process"] >= row["unrelated"] {
		t.Fatalf("primary route not visible at the top: %v", row)
	}
	if !strings.Contains(layout.Edges[0].D, "V16 H") {
		t.Fatalf("cross-stage edge does not route above intervening nodes: %s", layout.Edges[0].D)
	}
}

func TestIntrusionPathGapSummarizesRepeatedSources(t *testing.T) {
	sources := []string{
		"/proc/117/exe", "/proc/452/exe", "worker(pid=117) 内存扫描", "worker(pid=452) 内存扫描",
		"source-a", "source-b", "source-c", "source-d", "/var/log/auth.log", "/var/log/nginx/access.log", "auditd",
	}
	g := &model.IntrusionPathGraph{Gaps: []model.PathGap{{
		StageLabel: "执行", MissingSources: sources, Reason: "readlink /proc/117/exe: permission denied",
	}}}
	b, err := HTML(model.ScanResult{IntrusionPath: g})
	if err != nil {
		t.Fatal(err)
	}
	html := string(b)
	start := strings.Index(html, "<h3>断链 / 缺日志</h3>")
	if start < 0 {
		t.Fatal("missing gap section")
	}
	preview, details, ok := strings.Cut(html[start:], "<details><summary>查看全部 11 个来源及原因</summary>")
	details, _, closed := strings.Cut(details, "</details>")
	if !ok || !closed {
		t.Fatal("missing collapsed source details")
	}
	for _, want := range []string{"/var/log/auth.log", "/var/log/nginx/access.log", "auditd",
		"/proc/*/exe：2 个进程", "进程内存扫描：2 个进程", "另有 2 个来源"} {
		if !strings.Contains(preview, want) {
			t.Errorf("preview is missing %q", want)
		}
	}
	for _, source := range sources {
		if !strings.Contains(details, "<li>"+source+"</li>") {
			t.Errorf("full list is missing %q", source)
		}
	}
	for _, hidden := range []string{"/proc/117/exe", "worker(pid=", "source-d", "permission denied"} {
		if strings.Contains(preview, hidden) {
			t.Errorf("preview leaks detail %q", hidden)
		}
	}
	if !strings.Contains(details, g.Gaps[0].Reason) {
		t.Error("full details lost the collector reason")
	}
}
