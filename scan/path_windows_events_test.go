package scan

import (
	"slices"
	"testing"

	"guardian/model"
)

func TestIntrusionPathWindowsHistoricalEvidence(t *testing.T) {
	const marker = `C:\Lab Files\marker.ps1`
	const image = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	const sysmon = "Microsoft-Windows-Sysmon/Operational"
	event := func(channel string, id int, stamp string, risk model.RiskLevel, w model.WindowsEventEvidence) model.EventLogItem {
		return model.EventLogItem{Channel: channel, EventID: id, Time: "2026-01-02T10:" + stamp + "Z", RiskLevel: risk, WindowsEvidence: &w}
	}
	info, medium, high := model.RiskInfo, model.RiskMedium, model.RiskHigh
	r := model.ScanResult{
		Host:         model.HostInfo{OS: "windows"},
		FileTimeline: []model.FileTimelineItem{{Path: marker, RiskLevel: high}},
		EventLogs: []model.EventLogItem{
			event("Security", 4625, "00:00", info, model.WindowsEventEvidence{User: "alice", Domain: "LAB"}),
			event("Security", 4624, "01:00", info, model.WindowsEventEvidence{User: "Alice", Domain: "lab"}),
			event("Security", 4720, "01:20", medium, model.WindowsEventEvidence{User: "Alice", Domain: "LAB", SID: "S-1-5-21-1001"}),
			event("Security", 4732, "01:40", medium, model.WindowsEventEvidence{SID: "S-1-5-21-1001"}),
			event("Security", 4688, "02:00", info, model.WindowsEventEvidence{PID: 18, Image: image, User: `LAB\alice`, SID: "S-1-5-21-1001", Command: `powershell -File "` + marker + `"`}),
			event(sysmon, 1, "03:00", info, model.WindowsEventEvidence{PID: 19, ParentPID: 18, Image: marker, ProcessGUID: "child"}),
			event("PowerShell/Operational", 4104, "03:01", info, model.WindowsEventEvidence{Script: `& '` + marker + `'`}),
			event("System", 7045, "04:00", medium, model.WindowsEventEvidence{Object: "Example service", Command: `"` + marker + `"`}),
			event("Security", 4698, "04:10", medium, model.WindowsEventEvidence{Object: "Example task", Command: `powershell -File "` + marker + `"`}),
			event("Security", 4702, "04:20", medium, model.WindowsEventEvidence{Object: "Example task update", Command: `powershell -File "` + marker + `"`}),
			event(sysmon, 13, "04:30", medium, model.WindowsEventEvidence{Object: "Example Run value", Command: `powershell -File "` + marker + `"`}),
			event(sysmon, 3, "05:00", info, model.WindowsEventEvidence{PID: 19, Image: `c:/lab files/marker.ps1`, ProcessGUID: "child", Endpoint: "127.0.0.1", Port: 9000}),
			event(sysmon, 3, "05:01", info, model.WindowsEventEvidence{PID: 19, Image: marker, ProcessGUID: "other", Endpoint: "127.0.0.1", Port: 9001}),
			event(sysmon, 3, "05:02", info, model.WindowsEventEvidence{PID: 19, Image: image, ProcessGUID: "child", Endpoint: "127.0.0.1", Port: 9002}),
		},
	}
	graph := BuildIntrusionPath(&r)
	nodes := map[string]model.PathNode{}
	for _, node := range graph.Nodes {
		nodes[node.ID] = node
	}
	want := map[string]int{
		"payload-windows-execution": 3, "parent-process": 1, "windows-logon-pair": 1, "windows-account-group": 1,
		"windows-event-account": 3, "windows-execution-persistence": 12, "windows-process-connection": 1,
	}
	for _, edge := range graph.Edges {
		if _, ok := want[edge.Relation]; !ok {
			continue
		}
		want[edge.Relation]--
		context := nodes[edge.From].Stage == nodes[edge.To].Stage
		if edge.Context != context || edge.Confidence != model.PathEvidenced || len(edge.Evidence) != 2 {
			t.Errorf("unexpected evidence edge: %+v", edge)
		}
	}
	for relation, remaining := range want {
		if remaining != 0 {
			t.Errorf("%s: expected edge count off by %d", relation, remaining)
		}
	}
	if len(graph.Chains) != 1 {
		t.Fatalf("want one anchored component, got %+v", graph.Chains)
	}
	r.FileTimeline[0].RiskLevel = medium
	if graph = BuildIntrusionPath(&r); len(graph.Chains) != 0 {
		t.Fatalf("unanchored evidence must not create a chain: %+v", graph.Chains)
	}

	r.FileTimeline[0].RiskLevel = high
	r.FileTimeline[0].Path = `D:\other\marker.ps1`
	r.FileTimeline[0].ModTime = "2026-01-02T10:01:00Z"
	r.Sources = []model.SourceStatus{{Dimension: model.DimLogAudit, Source: sysmon, Status: model.SourceNoPermission}}
	graph = BuildIntrusionPath(&r)
	if len(graph.Chains) != 0 {
		t.Fatalf("time and basename alone must not anchor a historical chain: %+v", graph.Chains)
	}
	if !slices.ContainsFunc(graph.Gaps, func(g model.PathGap) bool {
		return g.Stage == model.PathImpact && slices.Contains(g.MissingSources, sysmon)
	}) {
		t.Fatalf("unread Sysmon must remain an impact gap: %+v", graph.Gaps)
	}
}

func TestIntrusionPathWindowsTaskInventory(t *testing.T) {
	const task = `C:\Windows\System32\Tasks\Vendor\Example`
	r := model.ScanResult{
		Host:         model.HostInfo{OS: "windows"},
		FileTimeline: []model.FileTimelineItem{{Path: task, RiskLevel: model.RiskMedium}},
		Persistence: []model.PersistenceItem{
			{Category: "计划任务", Name: "Vendor Example", Location: `c:/windows/system32/tasks/vendor/example`, RiskLevel: model.RiskInfo},
			{Category: "计划任务", Name: "Other Example", Location: `C:\Windows\System32\Tasks\Other\Example`, RiskLevel: model.RiskInfo},
		},
	}
	for _, risk := range []model.RiskLevel{model.RiskMedium, model.RiskHigh} {
		r.FileTimeline[0].RiskLevel = risk
		g := BuildIntrusionPath(&r)
		reportable := risk == model.RiskHigh
		if len(g.Nodes) != 2 || g.Nodes[1].Label != "Vendor Example" || len(g.Edges) != 1 ||
			g.Edges[0].Relation != "windows-task-file" || g.Edges[0].Confidence != model.PathEvidenced ||
			g.Edges[0].Context == reportable || (len(g.Chains) != 0) != reportable {
			t.Fatalf("risk %s: unexpected task graph: %+v", risk, g)
		}
	}
}

func TestIntrusionPathWindowsExecutionToPersistenceInventory(t *testing.T) {
	const image = `C:\Windows\System32\cmd.exe`
	const script = `C:\Lab\example.cmd`
	r := model.ScanResult{
		Host: model.HostInfo{OS: "windows"},
		EventLogs: []model.EventLogItem{{
			Channel: "Security", EventID: 4688, Time: "2026-01-02T10:00:00Z", RiskLevel: model.RiskHigh,
			WindowsEvidence: &model.WindowsEventEvidence{PID: 100, Image: image, Command: `cmd.exe /c ` + script},
		}},
		Persistence: []model.PersistenceItem{
			{Name: "Matching action", Command: image + " /c " + script, RiskLevel: model.RiskInfo},
			{Name: "Only interpreter matches", Command: image + ` /c C:\Other\example.cmd`, RiskLevel: model.RiskInfo},
		},
	}
	g := BuildIntrusionPath(&r)
	if len(g.Nodes) != 2 || len(g.Chains) != 1 || len(g.Edges) != 1 ||
		g.Nodes[0].Label != "Matching action" || g.Edges[0].Relation != "windows-execution-persistence" ||
		g.Edges[0].Confidence != model.PathEvidenced || g.Edges[0].Context {
		t.Fatalf("unexpected persistence graph: %+v", g)
	}
}

func TestIntrusionPathWindowsAuditCoverage(t *testing.T) {
	const powershell = "Microsoft-Windows-PowerShell/Operational"
	const tasks = "Microsoft-Windows-TaskScheduler/Operational"
	r := model.ScanResult{
		Host: model.HostInfo{OS: "windows"},
		EventLogs: []model.EventLogItem{{
			Channel: "PowerShell/Operational", EventID: 4104, Category: "脚本块日志未开启", Detail: "Policy disabled",
		}},
		Sources: []model.SourceStatus{
			{Dimension: model.DimLogAudit, Source: powershell, Status: model.SourceRead},
			{Dimension: model.DimLogAudit, Source: tasks, Status: model.SourceHitLimit},
		},
	}
	g := BuildIntrusionPath(&r)
	for stage, sources := range map[string][]string{model.PathExecution: {powershell, tasks}, model.PathPersistence: {tasks}} {
		for _, source := range sources {
			if !slices.ContainsFunc(g.Gaps, func(gap model.PathGap) bool {
				return gap.Stage == stage && slices.Contains(gap.MissingSources, source)
			}) {
				t.Errorf("missing %s gap for %s: %+v", stage, source, g.Gaps)
			}
		}
	}
}
