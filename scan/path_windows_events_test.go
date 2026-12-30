package scan

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"guardian/model"
)

func TestIntrusionPathWindowsRDPWithLiveProcess(t *testing.T) {
	r := model.ScanResult{
		Host: model.HostInfo{OS: "windows"},
		EventLogs: []model.EventLogItem{{
			Channel: "Security", EventID: 4624, Category: "RDP 远程登录",
			Time: "2026-01-02T10:00:00Z", Detail: "登录账号=operator；来源IP=192.0.2.7",
			RiskLevel: model.RiskMedium, WindowsEvidence: &model.WindowsEventEvidence{User: "operator", Domain: "CORP", SID: "S-1-5-21-1-2-3-1002"},
		}},
		Processes:   []model.ProcessInfo{{PID: 42, Name: "runner.exe", RiskLevel: model.RiskHigh, CreateTime: time.Date(2026, 1, 2, 10, 1, 0, 0, time.UTC).UnixMilli()}},
		Connections: []model.Connection{{PID: 42, RemoteAddr: "192.0.2.7", RemotePort: 443}},
	}
	g := BuildIntrusionPath(&r)
	if len(g.Nodes) != 2 || len(g.Chains) != 1 || len(g.Edges) != 1 ||
		g.Edges[0].Relation != "event-ip" || g.Edges[0].Context || g.Edges[0].Confidence != model.PathEvidenced {
		t.Fatalf("scored RDP logon did not link to live process: %+v", g)
	}
	for _, risk := range []model.RiskLevel{model.RiskInfo, model.RiskLow} {
		r.EventLogs[0].RiskLevel = risk
		if g := BuildIntrusionPath(&r); len(g.Edges) != 0 || len(g.Chains) != 0 {
			t.Fatalf("unscored logon produced a live link: %+v", g)
		}
	}
	r.EventLogs[0].RiskLevel = model.RiskMedium
	r.Processes[0].CreateTime = time.Date(2026, 1, 2, 11, 0, 0, 0, time.UTC).UnixMilli()
	if g := BuildIntrusionPath(&r); len(g.Chains) != 1 || len(g.Edges) != 1 || g.Edges[0].Relation != "event-ip" {
		t.Fatalf("ordered exact peer match lost after 30 minutes: %+v", g)
	}
	busy := r
	busy.Processes = append([]model.ProcessInfo(nil), r.Processes...)
	busy.Connections = append([]model.Connection(nil), r.Connections...)
	for i := int32(43); i <= 54; i++ {
		p := r.Processes[0]
		p.PID = i
		busy.Processes = append(busy.Processes, p)
		busy.Connections = append(busy.Connections, model.Connection{PID: i, RemoteAddr: "192.0.2.7", RemotePort: 443})
	}
	recent := &busy.Processes[len(busy.Processes)-1]
	recent.CreateTime = time.Date(2026, 1, 2, 10, 1, 0, 0, time.UTC).UnixMilli()
	g = BuildIntrusionPath(&busy)
	if len(g.Edges) != 12 || !slices.ContainsFunc(g.Nodes, func(n model.PathNode) bool {
		return n.Unix == recent.CreateTime/1000 && n.Kind == "Process" &&
			slices.ContainsFunc(g.Edges, func(e model.PathEdge) bool { return e.To == n.ID && e.Relation == "event-ip" })
	}) {
		t.Fatalf("long-delay peers consumed the recent link's budget: %+v", g.Edges)
	}
	r.Processes[0].Username = "operator"
	r.Connections[0].RemoteAddr = "192.0.2.8"
	if g := BuildIntrusionPath(&r); len(g.Chains) != 0 || len(g.Edges) != 0 {
		t.Fatalf("long-window RDP link without the same peer: %+v", g)
	}
	r.Connections[0].RemoteAddr = "192.0.2.7"
	r.Processes[0].CreateTime = time.Date(2026, 1, 2, 9, 59, 0, 0, time.UTC).UnixMilli()
	if g := BuildIntrusionPath(&r); len(g.Edges) != 0 || len(g.Chains) != 0 {
		t.Fatalf("RDP logon linked to an earlier process: %+v", g)
	}
}

func TestIntrusionPathWindowsRDPDoesNotMatchLocalNamesake(t *testing.T) {
	r := model.ScanResult{
		Host: model.HostInfo{OS: "windows", Hostname: "LAB"},
		EventLogs: []model.EventLogItem{{
			Channel: "Security", EventID: 4624, Category: "RDP 远程登录",
			Detail: "登录账号=operator；来源IP=192.0.2.7", RiskLevel: model.RiskMedium,
			WindowsEvidence: &model.WindowsEventEvidence{User: "operator", Domain: "CORP", SID: "S-1-5-21-1-2-3-1002"},
		}},
		Accounts: []model.AccountItem{{Username: "operator", RiskLevel: model.RiskHigh}},
	}
	if g := BuildIntrusionPath(&r); len(g.Edges) != 0 || len(g.Chains) != 0 {
		t.Fatalf("matched a local account by unqualified name: %+v", g)
	}
}

func TestIntrusionPathWindowsPrunesHistoricalNoise(t *testing.T) {
	const sysmon = "Microsoft-Windows-Sysmon/Operational"
	const marker = `C:\inetpub\wwwroot\test_shell.aspx`
	const cmd = `C:\Windows\System32\cmd.exe`
	const worker = `C:\Windows\System32\inetsrv\w3wp.exe`
	stamp := time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)
	event := func(channel string, id int, delta time.Duration, risk model.RiskLevel, w model.WindowsEventEvidence) model.EventLogItem {
		return model.EventLogItem{Channel: channel, EventID: id, Time: stamp.Add(delta).Format(time.RFC3339), RiskLevel: risk, WindowsEvidence: &w}
	}
	info, high := model.RiskInfo, model.RiskHigh
	r := model.ScanResult{
		Host: model.HostInfo{OS: "windows"},
		WebLogs: []model.WebLogItem{{SamplePath: "/test_shell.aspx?cmd=C%3A%5CLab%5Cexample.cmd", RiskLevel: model.RiskMedium,
			SampleTime: stamp.Add(-time.Hour).Format(time.RFC3339), IISRequestTimes: []int64{stamp.Unix()}}},
		Persistence: []model.PersistenceItem{{Category: "Webshell", Name: "test_shell.aspx", Command: marker, RiskLevel: high}},
		EventLogs: []model.EventLogItem{
			event("Security", 4624, -time.Minute, info, model.WindowsEventEvidence{User: "operator"}),
			event("Security", 4688, -time.Second, info, model.WindowsEventEvidence{PID: 20, Image: worker}),
			event(sysmon, 1, -time.Second, info, model.WindowsEventEvidence{PID: 21, ParentPID: 20, ParentImage: worker, Image: cmd,
				User: "operator", Command: `cmd.exe /c C:\Lab\example.cmd`}),
			event("System", 7045, time.Second, info, model.WindowsEventEvidence{Object: "Example", Command: `C:\Lab\example.cmd`}),
			event(sysmon, 3, time.Second, info, model.WindowsEventEvidence{PID: 21, Image: cmd, Endpoint: "127.0.0.1", Port: 9000}),
			event("Security", 4688, time.Second, info, model.WindowsEventEvidence{PID: 90, ParentImage: "not-w3wp.exe", Image: cmd}),
			event("Security", 4688, time.Minute, info, model.WindowsEventEvidence{PID: 91, ParentImage: worker, Image: cmd}),
			event("Security", 4688, time.Second, info, model.WindowsEventEvidence{PID: 92, ParentImage: worker, Image: `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`}),
			event("Security", 4688, time.Second, info, model.WindowsEventEvidence{PID: 93, ParentImage: worker, Image: cmd, Command: "cmd.exe /c other"}),
		},
	}
	for i := 0; i < 350; i++ {
		risk := info
		if i == 0 {
			risk = high
		}
		r.EventLogs = append(r.EventLogs, event("Security", 4688, time.Second, risk, model.WindowsEventEvidence{
			PID: int32(100 + i), ParentPID: 99 + int32(i), Image: fmt.Sprintf(`C:\Benign\tool%d.exe`, i), User: "operator",
		}))
	}
	for i := 0; i < 20; i++ {
		r.EventLogs = append(r.EventLogs, event("Security", 4688, 2*time.Second, info, model.WindowsEventEvidence{
			PID: int32(600 + i), ParentPID: 21, Image: `C:\Benign\helper.exe`,
		}))
	}
	g := BuildIntrusionPath(&r)
	if len(g.Chains) != 1 || len(g.Nodes) != 9 || len(g.Edges) != 8 {
		t.Fatalf("want 9 nodes, 8 edges, 1 chain, got %d/%d/%d", len(g.Nodes), len(g.Edges), len(g.Chains))
	}
	for _, relation := range []string{"web-file", "iis-webshell-child", "windows-process-connection", "windows-execution-persistence"} {
		if !slices.ContainsFunc(g.Edges, func(e model.PathEdge) bool {
			return e.Relation == relation && !e.Context && e.Confidence == model.PathEvidenced
		}) {
			t.Errorf("missing planted edge %s", relation)
		}
	}
	if !slices.ContainsFunc(g.Gaps, func(gap model.PathGap) bool {
		return gap.Stage == model.PathExecution && slices.Contains(gap.MissingSources, "Windows 历史事件关联上限")
	}) {
		t.Fatal("missing historical fan-out gap")
	}
	r.WebLogs[0].IISRequestTimes = nil
	if g = BuildIntrusionPath(&r); len(g.Nodes) != 2 || len(g.Edges) != 1 {
		t.Fatalf("failed request must not connect the worker child: %d/%d", len(g.Nodes), len(g.Edges))
	}
}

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
			event("Security", 4624, "01:00", info, model.WindowsEventEvidence{User: "Alice", Domain: "lab", LogonID: "0x42"}),
			event("Security", 4720, "01:20", medium, model.WindowsEventEvidence{User: "Alice", Domain: "LAB", SID: "S-1-5-21-1001"}),
			event("Security", 4732, "01:40", medium, model.WindowsEventEvidence{SID: "S-1-5-21-1001"}),
			event("Security", 4688, "02:00", info, model.WindowsEventEvidence{PID: 18, Image: image, User: `LAB\alice`, SID: "S-1-5-21-1001", LogonID: "0x042", Command: `powershell -File "` + marker + `"`}),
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
