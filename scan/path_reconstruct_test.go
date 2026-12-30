package scan

import (
	"slices"
	"strings"
	"testing"
	"time"

	"guardian/model"
)

func TestIntrusionPathExtendsAnchoredWebEvidence(t *testing.T) {
	stamp := int64(1767348000)
	info, high := model.RiskInfo, model.RiskHigh
	res := model.ScanResult{
		Host: model.HostInfo{OS: "linux"},
		Processes: []model.ProcessInfo{
			{Name: "php-fpm8.3", PID: 10, Username: "www-data", RiskLevel: info},
			{Name: "php-fpm8.3", PID: 11, PPID: 10, Cwd: "/var/www/html", CreateTime: stamp * 1000, Username: "www-data", RiskLevel: info},
			{Name: "launcher", PID: 12, PPID: 11, CreateTime: stamp * 1000, RiskLevel: info},
			{Name: "python3", PID: 42, PPID: 12, Cwd: "/var/www/html", Username: "www-data", Exe: "/usr/bin/python3.12",
				Cmdline: "python3 /tmp/worker.py", CreateTime: (stamp + 1) * 1000, RiskLevel: info},
			{Name: "unrelated", PID: 43, PPID: 1, Cwd: "/var/www/html", Username: "root", CreateTime: (stamp + 1) * 1000, RiskLevel: info},
			{Name: "other-site", PID: 44, PPID: 11, Cwd: "/var/www/html-old", CreateTime: (stamp + 1) * 1000, RiskLevel: info},
			{Name: "older-worker", PID: 45, PPID: 11, Cwd: "/var/www/html", CreateTime: (stamp - 1) * 1000, RiskLevel: info},
			{Name: "python3", PID: 46, PPID: 1, Cwd: "/var/www/html", Cmdline: "python3 -m jobs", CreateTime: (stamp + 1) * 1000, RiskLevel: info},
		},
		Persistence: []model.PersistenceItem{
			{Name: "worker.service", Category: "systemd", Command: "ExecStart=/usr/bin/python3 /tmp/worker.py", Location: "/etc/systemd/system/worker.service", ModUnix: stamp + 2, RiskLevel: info},
			{Name: "ssh.service", Category: "systemd", Command: "ExecStart=/usr/bin/python3.12 /opt/unrelated.py", Location: "/etc/systemd/system/ssh.service", User: "root", ModUnix: stamp + 2, RiskLevel: info},
		},
		Connections: []model.Connection{
			{Proto: "tcp", PID: 42, RemoteAddr: "127.0.0.1", RemotePort: 37445, Status: "ESTABLISHED", RiskLevel: info},
			{Proto: "tcp", PID: 42, LocalAddr: "127.0.0.1", LocalPort: 38445, Status: "LISTEN", RiskLevel: model.RiskLow},
			{Proto: "tcp", PID: 43, RemoteAddr: "127.0.0.1", RemotePort: 37445, RiskLevel: info},
			{Proto: "tcp", PID: 42, LocalAddr: "127.0.0.1", LocalPort: 39445, Status: "CLOSE", RiskLevel: info},
			{Proto: "tcp", RemoteAddr: "127.0.0.1", RemotePort: 40445, RiskLevel: info},
		},
	}
	if g := BuildIntrusionPath(&res); len(g.Chains) != 0 || len(g.Nodes) != 0 || len(g.Edges) != 0 {
		t.Fatalf("unanchored info was retained: %+v", g)
	}
	res.WebLogs = []model.WebLogItem{{SamplePath: "/example.php", RiskLevel: high}}
	res.Persistence = append(res.Persistence, model.PersistenceItem{Category: "Webshell", Name: "example.php",
		Command: "/var/www/html/example.php", User: "www-data", ModUnix: stamp, RiskLevel: high})
	g := BuildIntrusionPath(&res)
	if len(g.Nodes) != 6 || len(g.Chains) != 1 || len(g.Chains[0].NodeIDs) != 4 || len(g.Chains[0].Branches) != 2 {
		t.Fatalf("expected entry, payload, worker and three linked sinks only: %+v", g)
	}
	want := map[string]int{"web-file": 1, "web-child-process": 1, "persistence-process": 1, "process-connection": 2}
	for _, e := range g.Edges {
		want[e.Relation]--
		if e.Context || e.Confidence != model.PathEvidenced || len(e.Evidence) < 2 {
			t.Errorf("expected evidence on each branch: %+v", e)
		}
		if e.Relation == "web-child-process" && (!strings.Contains(e.Reason, "PID 11") || !strings.Contains(e.Reason, "/var/www/html")) {
			t.Errorf("missing ancestry and cwd in evidence: %+v", e)
		}
	}
	for relation, count := range want {
		if count != 0 {
			t.Errorf("unexpected number of %s edges: %d remaining", relation, count)
		}
	}

	res.Processes[3].PPID = 1
	res.Persistence[0].Command = "ExecStart=/opt/start"
	res.Persistence[0].User = "www-data"
	g = BuildIntrusionPath(&res)
	for _, want := range []string{"web-cwd-process", "time-window"} {
		if !slices.ContainsFunc(g.Edges, func(e model.PathEdge) bool {
			return e.Relation == want && !e.Context && e.Confidence == model.PathInferred && len(e.Evidence) == 2
		}) {
			t.Errorf("missing inferred %q edge: %+v", want, g.Edges)
		}
	}

	res.Processes[3].CreateTime = (stamp + pathWindow + 1) * 1000
	g = BuildIntrusionPath(&res)
	if len(g.Nodes) != 2 || len(g.Edges) != 1 || !slices.ContainsFunc(g.Gaps, func(gap model.PathGap) bool {
		return gap.Stage == model.PathExecution
	}) {
		t.Fatalf("stale attribution did not leave an execution gap: %+v", g)
	}
}

func TestBuildIntrusionPathDirectEvidence(t *testing.T) {
	high := model.RiskHigh
	res := model.ScanResult{
		WebLogs: []model.WebLogItem{{Source: "aggregate.log", SampleSource: "site.log", ClientIP: "192.0.2.7",
			SamplePath: "/uploads/agent%2Ephp?probe=1", SampleTime: "2026-01-02T10:00:00Z", RiskLevel: high}},
		EventLogs: []model.EventLogItem{{Channel: "auth.log", Category: "登录聚合",
			Detail: "addr=192.0.2.7 user=operator path=/etc/cron.d/path-test", RiskLevel: high}},
		Persistence: []model.PersistenceItem{
			{Category: "Webshell", Name: "agent.php", Command: "/srv/site/uploads/agent.php", RiskLevel: high},
			{Category: "cron", Name: "path-test", Location: "/etc/cron.d/path-test", RiskLevel: high},
		},
		Processes: []model.ProcessInfo{
			{Name: "normal-parent", PID: 20, RiskLevel: model.RiskInfo},
			{Name: "interpreter", PID: 42, PPID: 20, Cmdline: "php /srv/site/uploads/agent.php /etc/cron.d/path-test", RiskLevel: high},
			{Name: "unrelated-normal", PID: 21, RiskLevel: model.RiskInfo},
		},
		Connections: []model.Connection{{PID: 42, RemoteAddr: "192.0.2.7", RemotePort: 443, RiskLevel: high}},
		FileTimeline: []model.FileTimelineItem{
			{Path: "/srv/site/uploads/agent.php", RiskLevel: high},
			{Path: "/etc/cron.d/path-test", RiskLevel: high},
		},
		RuleHits:   []model.RuleHitItem{{Path: "/srv/site/uploads/agent.php", Rule: "test", RiskLevel: high}},
		MemShell:   []model.MemShellItem{{PID: 42, RiskLevel: high}},
		CmdHistory: []model.CmdHistoryItem{{User: "admin", Command: "sudo useradd operator", RiskLevel: high}},
		Accounts:   []model.AccountItem{{Username: "operator", RiskLevel: high}},
	}
	g := BuildIntrusionPath(&res)
	if g.Nodes[0].Evidence[0].Source != "site.log" || g.Nodes[0].Unix != 1767348000 {
		t.Fatalf("wrong request provenance: %+v", g.Nodes[0])
	}
	nodes := map[string]model.PathNode{}
	for _, n := range g.Nodes {
		if strings.Contains(n.Label, "unrelated-normal") {
			t.Fatal("unrelated normal process was promoted")
		}
		nodes[n.ID] = n
	}
	edges := map[string]bool{}
	for _, e := range g.Edges {
		if e.Confidence != model.PathEvidenced || len(e.Evidence) < 2 {
			t.Fatalf("missing direct evidence: %+v", e)
		}
		if e.Context != (e.Relation == "parent-process") {
			t.Fatalf("unexpected context classification: %+v", e)
		}
		edges[e.Relation+" "+nodes[e.From].Kind+" "+nodes[e.To].Kind] = true
	}
	for _, want := range []string{
		"web-file WebLog Webshell", "web-file WebLog FileTimeline", "web-file WebLog RuleHit",
		"event-ip EventLog Process", "event-user EventLog Account", "event-path EventLog Persistence",
		"parent-process Process Process", "payload-process Webshell Process", "payload-process FileTimeline Process",
		"payload-process RuleHit Process", "payload-process MemShell Process", "command-persistence Process Persistence",
		"command-persistence CmdHistory Account", "process-connection Process Connection", "file-persistence FileTimeline Persistence",
	} {
		if !edges[want] {
			t.Errorf("missing %s", want)
		}
	}
	for _, chain := range g.Chains {
		for i := 1; i < len(chain.NodeIDs); i++ {
			if !slices.ContainsFunc(g.Edges, func(e model.PathEdge) bool {
				return e.From == chain.NodeIDs[i-1] && e.To == chain.NodeIDs[i]
			}) {
				t.Fatalf("chain includes unlinked nodes: %v", chain)
			}
		}
	}
}

func TestBuildIntrusionPathInferenceUsesTrustedTime(t *testing.T) {
	start := time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)
	res := model.ScanResult{
		WebLogs: []model.WebLogItem{{SamplePath: "/other.php", SampleTime: start.Format(time.RFC3339), RiskLevel: model.RiskMedium}},
		FileTimeline: []model.FileTimelineItem{
			{Path: "/srv/one.php", Timestomp: true, ModUnix: start.Add(time.Hour).Unix(), TrustUnix: start.Add(30 * time.Minute).Unix(), RiskLevel: model.RiskHigh},
			{Path: "/srv/two.php", Timestomp: true, ModUnix: start.Add(time.Minute).Unix(), TrustUnix: start.Add(31 * time.Minute).Unix(), RiskLevel: model.RiskHigh},
			{Path: "/srv/three.php", Timestomp: true, ModUnix: start.Add(time.Minute).Unix(), RiskLevel: model.RiskHigh},
		},
	}
	g := BuildIntrusionPath(&res)
	if len(g.Edges) != 1 || g.Edges[0].To != g.Nodes[1].ID || g.Edges[0].Confidence != model.PathInferred ||
		!strings.Contains(g.Edges[0].Reason, "时间窗推测") || len(g.Edges[0].Evidence) != 0 {
		t.Fatalf("expected only one time-window edge, got %+v", g.Edges)
	}
	if !g.Edges[0].Context || len(g.Chains) != 0 {
		t.Fatalf("time alone must not create a path: %+v", g)
	}
}

func TestBuildIntrusionPathSourcesWithoutFindings(t *testing.T) {
	res := model.ScanResult{Processes: []model.ProcessInfo{{PID: 42, RiskLevel: model.RiskLow}}}
	g := BuildIntrusionPath(&res)
	if len(g.Nodes)+len(g.Chains)+len(g.Edges)+len(g.Gaps) != 0 {
		t.Fatalf("clean scan generated a graph: %+v", g)
	}
	res.Sources = []model.SourceStatus{
		{Dimension: model.DimWebLog, Source: "denied.log", Status: model.SourceNoPermission},
		{Dimension: model.DimWebLog, Source: "not-installed.log", Status: model.SourceNotFound},
	}
	res.Timeouts = []model.TimedOutPart{{Dimension: model.DimPersistence, Part: "Webshell 扫描"}}
	res.Coverage = []model.CoverageItem{{Dimension: model.DimProcess, Status: model.CoverageSkipped}}
	res.Unsupported = []model.UnsupportedPart{{Dimension: model.DimNetwork, Part: "socket owners"}}
	g = BuildIntrusionPath(&res)
	if len(g.Nodes) != 0 || len(g.Chains) != 0 || len(g.Gaps) != 4 {
		t.Fatalf("expected a gap-only graph: %+v", g)
	}
	want := map[string]string{model.PathEntry: "denied.log", model.PathPayload: "Webshell 扫描",
		model.PathExecution: model.DimProcess, model.PathImpact: "socket owners"}
	for _, gap := range g.Gaps {
		if !slices.Equal(gap.MissingSources, []string{want[gap.Stage]}) || gap.Impact == "" || gap.Between == "" {
			t.Errorf("incorrect gap: %+v", gap)
		}
	}
}

func TestBuildIntrusionPathDoesNotMatchSubstringsOrCycles(t *testing.T) {
	res := model.ScanResult{
		WebLogs:      []model.WebLogItem{{SamplePath: "/prefix-agent.php", RiskLevel: model.RiskHigh}},
		FileTimeline: []model.FileTimelineItem{{Path: "/srv/agent.php", RiskLevel: model.RiskHigh}},
		Processes: []model.ProcessInfo{
			{PID: 10, PPID: 11, Cmdline: "php /srv/agent.php.bak", RiskLevel: model.RiskHigh},
			{PID: 11, PPID: 10, RiskLevel: model.RiskHigh},
		},
	}
	g := BuildIntrusionPath(&res)
	if len(g.Edges) != 1 || g.Edges[0].Relation != "parent-process" {
		t.Fatalf("expected one acyclic parent link, got %+v", g.Edges)
	}
}

func TestIntrusionPathRebuiltAfterRescanAndRiskChanges(t *testing.T) {
	res := model.ScanResult{Persistence: []model.PersistenceItem{
		{Category: "Webshell", Name: "a.php", Command: "/var/www/a.php", RiskLevel: model.RiskHigh},
	}}
	fresh := TimelineRescan{WebLogs: []model.WebLogItem{{SamplePath: "/a.php", RiskLevel: model.RiskMedium}}}
	ApplyTimelineRescan(&res, fresh, ScanOptions{})
	if len(res.IntrusionPath.Edges) != 1 || res.Summary.IntrusionPathCount != 1 {
		t.Fatalf("rescan did not build the path: %+v", res.IntrusionPath)
	}
	res.WebLogs[0].RiskLevel = model.RiskInfo
	Resummarize(&res)
	if len(res.IntrusionPath.Edges) != 0 || len(res.IntrusionPath.Nodes) != 1 ||
		len(res.IntrusionPath.Chains) != 0 || res.Summary.IntrusionPathCount != 0 {
		t.Fatalf("risk downgrade retained old evidence: %+v", res.IntrusionPath)
	}
}

func TestIntrusionPathDoesNotEmitInferredOnlyChain(t *testing.T) {
	const stamp = 1767348000
	res := model.ScanResult{
		Host: model.HostInfo{OS: "linux"},
		Persistence: []model.PersistenceItem{{Category: "Webshell", Command: "/var/www/html/example.php",
			User: "www-data", ModUnix: stamp, RiskLevel: model.RiskHigh}},
		Processes: []model.ProcessInfo{
			{Name: "php-fpm", PID: 10, Username: "www-data", RiskLevel: model.RiskInfo},
			{Name: "worker", PID: 20, PPID: 1, Username: "www-data", Cwd: "/var/www/html",
				CreateTime: (stamp + 1) * 1000, RiskLevel: model.RiskInfo},
		},
	}
	g := BuildIntrusionPath(&res)
	if len(g.Edges) != 1 || g.Edges[0].Relation != "web-cwd-process" || g.Edges[0].Confidence != model.PathInferred {
		t.Fatalf("expected only one inferred web-CWD link: %+v", g.Edges)
	}
	if len(g.Chains) != 0 {
		t.Fatalf("inferred link alone yielded a chain: %+v", g.Chains)
	}
}

func TestIntrusionPathStandaloneFindingsAreNotChains(t *testing.T) {
	r := model.ScanResult{
		WebLogs:      []model.WebLogItem{{SamplePath: "/linked.php", RiskLevel: model.RiskMedium}},
		FileTimeline: []model.FileTimelineItem{{Path: "/srv/linked.php", RiskLevel: model.RiskHigh}},
		Processes:    []model.ProcessInfo{{PID: 42, Exe: "/tmp/unrelated", RiskLevel: model.RiskMedium}},
	}
	g := BuildIntrusionPath(&r)
	if len(g.Nodes) != 3 || len(g.Chains) != 1 || !slices.Equal(g.Chains[0].NodeIDs, []string{g.Nodes[0].ID, g.Nodes[1].ID}) {
		t.Fatalf("standalone finding is included in a chain: %+v", g)
	}
	if slices.ContainsFunc(g.Gaps, func(gap model.PathGap) bool {
		return gap.Stage == model.PathEntry && gap.Between == "链起点 → 执行"
	}) {
		t.Fatalf("standalone finding was reported as a path break: %+v", g.Gaps)
	}
}

func TestIntrusionPathSeparatesProcessContextAndGroupsBranches(t *testing.T) {
	res := model.ScanResult{
		Processes: []model.ProcessInfo{
			{PID: 1, RiskLevel: model.RiskHigh, Cmdline: "/etc/cron.d/marker"},
			{PID: 10, PPID: 1, RiskLevel: model.RiskMedium},
			{PID: 11, PPID: 10, RiskLevel: model.RiskMedium},
			{PID: 20, PPID: 1, RiskLevel: model.RiskInfo, Cmdline: "/etc/cron.d/marker"},
			{PID: 21, PPID: 20, RiskLevel: model.RiskHigh, Cmdline: "worker /srv/marker.php /etc/cron.d/marker"},
		},
	}
	clean := BuildIntrusionPath(&res)
	if len(clean.Chains) != 0 || len(clean.Gaps) != 0 || len(clean.Nodes) != 5 || len(clean.Edges) != 2 {
		t.Fatalf("process context was counted as a path or discarded: %+v", clean)
	}
	for _, e := range clean.Edges {
		if !e.Context || e.From == clean.Nodes[0].ID || e.To == clean.Nodes[0].ID {
			t.Fatalf("unexpected process context link: %+v", e)
		}
	}

	res.WebLogs = []model.WebLogItem{{SamplePath: "/marker.php", RiskLevel: model.RiskMedium}}
	res.Persistence = []model.PersistenceItem{
		{Category: "Webshell", Name: "marker.php", Command: "/srv/marker.php", RiskLevel: model.RiskHigh},
		{Name: "marker", Location: "/etc/cron.d/marker", RiskLevel: model.RiskHigh},
	}
	res.Connections = []model.Connection{{PID: 21, RiskLevel: model.RiskHigh}}
	g := BuildIntrusionPath(&res)
	if len(g.Chains) != 1 || len(g.Chains[0].Branches) != 1 {
		t.Fatalf("expected one group with two routes: %+v", g.Chains)
	}
	trunk := []string{g.Nodes[0].ID, g.Nodes[6].ID, g.Nodes[5].ID}
	if !slices.Equal(g.Chains[0].NodeIDs, append(slices.Clone(trunk), g.Nodes[7].ID)) ||
		!slices.Equal(g.Chains[0].Branches[0], append(slices.Clone(trunk), g.Nodes[8].ID)) {
		t.Fatalf("unexpected routes: %+v", g.Chains)
	}
	for _, e := range g.Edges {
		if !e.Context && (e.From == g.Nodes[1].ID || e.From == g.Nodes[4].ID) {
			t.Fatalf("initial or context-only parent joined a route: %+v", e)
		}
	}
}

func TestIntrusionPathKeepsMediumOnlyCrossStageMatchesAsCandidates(t *testing.T) {
	res := model.ScanResult{
		FileTimeline: []model.FileTimelineItem{{Path: "/opt/app/runtime", RiskLevel: model.RiskMedium}},
		Processes:    []model.ProcessInfo{{PID: 21, Exe: "/opt/app/runtime", RiskLevel: model.RiskMedium}},
	}
	g := BuildIntrusionPath(&res)
	if len(g.Chains) != 0 || len(g.Nodes) != 2 || len(g.Edges) != 1 || !g.Edges[0].Context ||
		g.Edges[0].Relation != "payload-process" || len(g.Edges[0].Evidence) == 0 {
		t.Fatalf("uncorroborated cross-stage match was presented as a path or discarded: %+v", g)
	}
}

func TestIntrusionPathKeepsMediumEntryAndPayloadInAnchoredGroup(t *testing.T) {
	res := model.ScanResult{
		WebLogs:      []model.WebLogItem{{SamplePath: "/agent.php", RiskLevel: model.RiskMedium}},
		FileTimeline: []model.FileTimelineItem{{Path: "/srv/agent.php", RiskLevel: model.RiskMedium}},
		Processes:    []model.ProcessInfo{{PID: 21, Cmdline: "php /srv/agent.php", RiskLevel: model.RiskHigh}},
	}
	g := BuildIntrusionPath(&res)
	if len(g.Chains) != 1 || !slices.Equal(g.Chains[0].NodeIDs, []string{g.Nodes[0].ID, g.Nodes[1].ID, g.Nodes[2].ID}) ||
		len(g.Edges) != 2 || g.Edges[0].Context || g.Edges[1].Context {
		t.Fatalf("high-risk execution did not anchor the evidenced entry and payload: %+v", g)
	}
	if slices.ContainsFunc(g.Gaps, func(gap model.PathGap) bool { return gap.Stage == model.PathEntry }) {
		t.Fatalf("linked request was reported as missing: %+v", g.Gaps)
	}
}

func TestIntrusionPathPrefersTimeCandidateInItsOwnEvidenceGroup(t *testing.T) {
	created := time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)
	res := model.ScanResult{
		FileTimeline: []model.FileTimelineItem{
			{Path: "/srv/agent.php", ModUnix: created.Add(-10 * time.Minute).Unix(), RiskLevel: model.RiskMedium},
			{Path: "/srv/unrelated.php", ModUnix: created.Add(-time.Minute).Unix(), RiskLevel: model.RiskMedium},
		},
		Processes: []model.ProcessInfo{
			{PID: 21, Cmdline: "php /srv/agent.php /etc/cron.d/marker", RiskLevel: model.RiskHigh},
			{PID: 22, Cmdline: "worker /etc/cron.d/marker", CreateTime: created.UnixMilli(), RiskLevel: model.RiskMedium},
		},
		Persistence: []model.PersistenceItem{{Name: "marker", Location: "/etc/cron.d/marker", RiskLevel: model.RiskMedium}},
	}
	assertInference := func(from int, context bool) {
		t.Helper()
		g := BuildIntrusionPath(&res)
		for _, e := range g.Edges {
			if e.Confidence == model.PathInferred && e.To == g.Nodes[3].ID {
				if e.From != g.Nodes[from].ID || e.Context != context {
					t.Fatalf("wrong inferred predecessor: %+v", e)
				}
				return
			}
		}
		t.Fatalf("missing inference: %+v", g.Edges)
	}
	assertInference(0, false)
	res.FileTimeline[0].ModUnix = created.Add(-31 * time.Minute).Unix()
	assertInference(1, true)
}

func TestIntrusionPathCronOwnerIsNotACommandReference(t *testing.T) {
	cron := pathFinding{PathNode: model.PathNode{Kind: "Persistence", Label: "operator"}, stage: pathPersistence,
		file: "/var/spool/cron/crontabs/operator", command: "0 3 * * * /opt/backup", user: "operator"}
	for _, execution := range []pathFinding{
		{PathNode: model.PathNode{Kind: "Process"}, file: "/usr/local/bin/operator"},
		{PathNode: model.PathNode{Kind: "CmdHistory"}, command: "id operator"},
	} {
		if relation, reason := directPathLink(execution, cron, nil, false); relation != "" {
			t.Errorf("%s linked to unrelated crontab: %s (%s)", execution.Kind, relation, reason)
		}
	}
	execution := pathFinding{PathNode: model.PathNode{Kind: "Process"}, command: "file /var/spool/cron/crontabs/operator"}
	if relation, _ := directPathLink(execution, cron, nil, false); relation != "command-persistence" {
		t.Errorf("explicit crontab path did not match: %q", relation)
	}
}

func TestIntrusionPathLinksHistoricalExecution(t *testing.T) {
	r := model.ScanResult{
		FileTimeline: []model.FileTimelineItem{{Path: "/srv/marker", RiskLevel: model.RiskHigh}},
		ExecArtifacts: []model.ExecArtifactItem{
			{Source: "auditd", Name: "/srv/marker", Detail: "successful exec", Time: "2026-01-02T10:20:00Z", RiskLevel: model.RiskHigh},
			{Source: "Prefetch", Name: "OTHER.EXE", Detail: "recent execution", RiskLevel: model.RiskMedium},
			{Source: "UserAssist", Name: "normal", RiskLevel: model.RiskLow},
		},
	}
	g := BuildIntrusionPath(&r)
	if len(g.Nodes) != 3 || len(g.Edges) != 1 {
		t.Fatalf("unexpected historical execution graph: %+v", g)
	}
	n := g.Nodes[1]
	if n.Stage != model.PathExecution || n.Kind != "ExecArtifact" || n.Unix != 1767349200 ||
		!slices.Contains(n.Evidence, model.PathEvidence{Source: "auditd", Detail: "successful exec"}) {
		t.Fatalf("missing auditd evidence: %+v", n)
	}
	if e := g.Edges[0]; e.To != n.ID || e.Relation != "payload-exec-artifact" || e.Confidence != model.PathEvidenced {
		t.Fatalf("missing historical execution link: %+v", e)
	}
}

func TestIntrusionPathParsesUnzonedTimesAsLocal(t *testing.T) {
	previous := time.Local
	time.Local = time.FixedZone("test-east", 8*60*60)
	t.Cleanup(func() { time.Local = previous })

	r := model.ScanResult{
		EventLogs:    []model.EventLogItem{{Category: "登录", Time: "2026-01-02 18:00:00", RiskLevel: model.RiskHigh}},
		FileTimeline: []model.FileTimelineItem{{Path: "/srv/artifact.php", ModUnix: time.Date(2026, 1, 2, 10, 10, 0, 0, time.UTC).Unix(), RiskLevel: model.RiskHigh}},
		CmdHistory:   []model.CmdHistoryItem{{Time: "2026-01-02 18:20:00", RiskLevel: model.RiskHigh}},
		WebLogs:      []model.WebLogItem{{SampleTime: "2026-01-02T10:20:00Z", RiskLevel: model.RiskHigh}},
	}
	g := BuildIntrusionPath(&r)
	at := func(hour, min int) int64 { return time.Date(2026, 1, 2, hour, min, 0, 0, time.UTC).Unix() }
	if g.Nodes[0].Unix != at(10, 20) || g.Nodes[1].Unix != at(10, 0) || g.Nodes[3].Unix != at(10, 20) ||
		len(g.Edges) != 2 || g.Edges[0].From != g.Nodes[1].ID || g.Edges[1].To != g.Nodes[3].ID {
		t.Fatalf("local and zoned times did not align: %+v %+v", g.Nodes, g.Edges)
	}
}

func TestPathPersistenceProcessUsesWholeQuotedPaths(t *testing.T) {
	process := pathFinding{file: "/usr/bin/python3", command: `python3 "/opt/My App/a.py"`}
	for _, tc := range []struct{ command, want string }{
		{`ExecStart=/usr/bin/python3 '/opt/My App/b.py'`, ""},
		{`ExecStart=/usr/bin/python3 '/opt/My App/a.py'`, "/opt/My App/a.py"},
		{`ExecStart=/usr/bin/python3 '/opt/My App/a.py`, ""},
	} {
		if got := pathPersistenceProcess(process, pathFinding{command: tc.command}); got != tc.want {
			t.Errorf("pathPersistenceProcess(%q) = %q, want %q", tc.command, got, tc.want)
		}
	}
}

func TestPathPersistenceProcessMatchesShellCommandArguments(t *testing.T) {
	process := pathFinding{file: "/usr/bin/python3", command: "python3 /tmp/worker.py"}
	for _, tc := range []struct{ command, want string }{
		{`ExecStart=/bin/sh -c '/usr/bin/python3 /tmp/worker.py'`, "/tmp/worker.py"},
		{`0 3 * * * sh -c '/usr/bin/python3 /tmp/worker.py'`, "/tmp/worker.py"},
		{`ExecStart=/bin/sh -c '/usr/bin/python3 /tmp/worker.py.backup'`, ""},
		{`ExecStart=/usr/bin/printf '/usr/bin/python3 /tmp/worker.py'`, ""},
		{`ExecStart=/bin/sh -c '/usr/bin/python3 "/tmp/worker.py other"'`, ""},
	} {
		if got := pathPersistenceProcess(process, pathFinding{command: tc.command}); got != tc.want {
			t.Errorf("pathPersistenceProcess(%q) = %q, want %q", tc.command, got, tc.want)
		}
	}
}

func TestIntrusionPathMatchesEquivalentPathSpellings(t *testing.T) {
	r := model.ScanResult{
		FileTimeline: []model.FileTimelineItem{{Path: "/tmp/./agent.sh", RiskLevel: model.RiskHigh}},
		Processes: []model.ProcessInfo{
			{Exe: "/tmp/agent.sh", PID: 40, RiskLevel: model.RiskHigh},
			{Exe: "/bin/sh", Cmdline: "sh /tmp/probe/../agent.sh", PID: 41, RiskLevel: model.RiskHigh},
			{Exe: "/tmp/other/./agent.sh", PID: 42, RiskLevel: model.RiskHigh},
		},
	}
	g := BuildIntrusionPath(&r)
	if len(g.Edges) != 2 || g.Edges[0].To != g.Nodes[1].ID || g.Edges[1].To != g.Nodes[2].ID {
		t.Fatalf("equivalent paths did not match or a different path was linked: %+v", g.Edges)
	}
}

func TestIntrusionPathRejectsConflictingAbsolutePayloadReferences(t *testing.T) {
	for _, tc := range []struct {
		os, payload, executable, command string
		want                             bool
	}{
		{"linux", "/srv/agent.php", "/opt/agent.php", "/opt/agent.php", false},
		{"linux", "/srv/agent.php", "/opt/agent.php", "agent.php", false},
		{"linux", "/srv/agent.php", "/bin/php", "php /opt/agent.php", false},
		{"linux", "/srv/agent.php", "/bin/php", "php /srv/agent.php", true},
		{"linux", "/srv/agent.php", "/bin/php", "php agent.php", true},
		{"windows", "C:\\inetpub\\agent.exe", "D:\\tools\\agent.exe", "", false},
		{"windows", "C:\\inetpub\\agent.exe", "c:\\INETPUB\\AGENT.EXE", "", true},
	} {
		t.Run(tc.os+"/"+tc.executable+"/"+tc.command, func(t *testing.T) {
			res := model.ScanResult{
				Host:         model.HostInfo{OS: tc.os},
				FileTimeline: []model.FileTimelineItem{{Path: tc.payload, RiskLevel: model.RiskHigh}},
				Processes:    []model.ProcessInfo{{Exe: tc.executable, Cmdline: tc.command, PID: 42, RiskLevel: model.RiskHigh}},
			}
			g := BuildIntrusionPath(&res)
			if (len(g.Edges) == 1) != tc.want {
				t.Fatalf("unexpected edges: %+v", g.Edges)
			}
		})
	}
}
