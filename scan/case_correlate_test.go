package scan

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/model"
)

func TestCorrelateCase_MultiHopLateralMovement(t *testing.T) {
	sharedHash := strings.Repeat("a", 64)

	web01 := LoadedScan{
		SourceFile: "web-01.json",
		Result: model.ScanResult{
			Host:     model.HostInfo{Hostname: "web-01", OS: "linux", Platform: "ubuntu"},
			ScanTime: "2026-12-30 10:30:00",
			Connections: []model.Connection{
				{Proto: "tcp", LocalAddr: "10.0.1.10", LocalPort: 443, RemoteAddr: "203.0.113.55", RemotePort: 51234, Status: "ESTABLISHED", PID: 100, ProcessName: "nginx", RiskLevel: model.RiskInfo},
				{Proto: "tcp", LocalAddr: "10.0.1.10", LocalPort: 55112, RemoteAddr: "10.0.1.20", RemotePort: 22, Status: "ESTABLISHED", PID: 202, ProcessName: "ssh", RiskLevel: model.RiskHigh, RiskReasons: []string{"异常内网 SSH 横向"}},
			},
			Processes: []model.ProcessInfo{
				{PID: 202, Name: "ssh", Cmdline: "ssh svc_sync@10.0.1.20", Username: "www-data", SHA256: sharedHash, RiskLevel: model.RiskHigh},
			},
			WebLogs: []model.WebLogItem{
				{Source: "/var/log/nginx/access.log", ClientIP: "203.0.113.55", Hits: 85, Bad4xx: 30, SamplePath: "/uploads/shell.jsp?cmd=id", SampleTime: "2026-12-30 10:00:00", LastTime: "2026-12-30 10:02:00", RiskLevel: model.RiskHigh, RiskReasons: []string{"疑似 Webshell 访问"}},
			},
			CmdHistory: []model.CmdHistoryItem{
				{User: "www-data", Shell: "bash", Command: "ssh svc_sync@10.0.1.20", Time: "2026-12-30 10:05:00", RiskLevel: model.RiskHigh},
			},
			Timeline: []model.TimelineEvent{
				{Time: "2026-12-30 10:00:00", Unix: 1798624800, Kind: "Web攻击", Summary: "203.0.113.55", Detail: "/uploads/shell.jsp?cmd=id", RiskLevel: model.RiskHigh},
			},
			Summary: model.Summary{HighCount: 3},
		},
	}

	app01 := LoadedScan{
		SourceFile: "app-01.json",
		Result: model.ScanResult{
			Host:     model.HostInfo{Hostname: "app-01", OS: "linux", Platform: "centos"},
			ScanTime: "2026-12-30 10:31:00",
			Connections: []model.Connection{
				{Proto: "tcp", LocalAddr: "10.0.1.20", LocalPort: 22, RemoteAddr: "10.0.1.10", RemotePort: 55112, Status: "ESTABLISHED", PID: 300, ProcessName: "sshd", RiskLevel: model.RiskInfo},
				{Proto: "tcp", LocalAddr: "10.0.1.20", LocalPort: 49200, RemoteAddr: "10.0.1.30", RemotePort: 445, Status: "ESTABLISHED", PID: 310, ProcessName: "python3", RiskLevel: model.RiskHigh, RiskReasons: []string{"异常 SMB 横向"}},
				{Proto: "tcp", LocalAddr: "10.0.1.20", LocalPort: 49201, RemoteAddr: "10.0.1.99", RemotePort: 445, Status: "SYN_SENT", PID: 310, ProcessName: "python3", RiskLevel: model.RiskMedium, RiskReasons: []string{"横向探测"}},
				{Proto: "tcp", LocalAddr: "10.0.1.20", LocalPort: 49202, RemoteAddr: "198.51.100.77", RemotePort: 4444, Status: "ESTABLISHED", PID: 311, ProcessName: "beacon", RiskLevel: model.RiskHigh, RiskReasons: []string{"疑似 C2 外联"}},
			},
			FileTimeline: []model.FileTimelineItem{
				{Path: "/tmp/loader", Name: "loader", ModTime: "2026-12-30 10:06:30", ModUnix: 1798625190, SHA256: sharedHash, RiskLevel: model.RiskHigh},
			},
			EventLogs: []model.EventLogItem{
				{Time: "2026-12-30 10:05:10", Channel: "auth.log", Category: "SSH 成功登录", Detail: "Accepted password for svc_sync from 10.0.1.10 port 55112 ssh2", RiskLevel: model.RiskHigh},
			},
			CmdHistory: []model.CmdHistoryItem{
				{User: "svc_sync", Shell: "bash", Command: "impacket-psexec svc_sync@10.0.1.30", Time: "2026-12-30 10:10:00", RiskLevel: model.RiskHigh},
			},
			Summary: model.Summary{HighCount: 4, MediumCount: 1},
		},
	}

	dc01 := LoadedScan{
		SourceFile: "dc-01.json",
		Result: model.ScanResult{
			Host:     model.HostInfo{Hostname: "dc-01", OS: "windows", Platform: "Windows Server 2022"},
			ScanTime: "2026-12-30 10:32:00",
			Connections: []model.Connection{
				{Proto: "tcp", LocalAddr: "10.0.1.30", LocalPort: 445, RemoteAddr: "0.0.0.0", RemotePort: 0, Status: "LISTEN", PID: 4, ProcessName: "System", RiskLevel: model.RiskInfo},
				{Proto: "tcp", LocalAddr: "10.0.1.30", LocalPort: 51100, RemoteAddr: "198.51.100.77", RemotePort: 4444, Status: "ESTABLISHED", PID: 888, ProcessName: "svchost.exe", RiskLevel: model.RiskHigh, RiskReasons: []string{"疑似 C2 外联"}},
			},
			EventLogs: []model.EventLogItem{
				{Time: "2026-12-30 10:10:20", Channel: "Security", EventID: 4624, Category: "SMB 横向登录", Detail: "登录账号=svc_sync；来源IP=10.0.1.20；LogonType=3", RiskLevel: model.RiskHigh},
				{Time: "2026-12-30 10:10:30", Channel: "System", EventID: 7045, Category: "远程服务安装(PsExec)", Detail: "登录账号=svc_sync；来源IP=10.0.1.20；ServiceName=PSEXESVC", RiskLevel: model.RiskHigh},
			},
			Summary: model.Summary{HighCount: 3},
		},
	}

	res := CorrelateCase([]LoadedScan{dc01, web01, app01}, nil, CaseOptions{Window: 24 * time.Hour})

	if res.Summary.HostCount != 3 {
		t.Fatalf("HostCount = %d, want 3", res.Summary.HostCount)
	}

	roleByName := map[string]string{}
	for _, h := range res.Hosts {
		roleByName[h.Hostname] = h.Role
	}
	if roleByName["web-01"] != model.CaseRoleEntry {
		t.Errorf("web-01 role = %q, want %q", roleByName["web-01"], model.CaseRoleEntry)
	}
	if roleByName["app-01"] != model.CaseRolePivot {
		t.Errorf("app-01 role = %q, want %q", roleByName["app-01"], model.CaseRolePivot)
	}
	if roleByName["dc-01"] != model.CaseRoleTarget {
		t.Errorf("dc-01 role = %q, want %q", roleByName["dc-01"], model.CaseRoleTarget)
	}

	// 验证存在 3 条有证据的横向边：EXT -> web-01, web-01 -> app-01, app-01 -> dc-01。
	if len(res.LateralEdges) != 3 {
		t.Fatalf("LateralEdges = %d, want 3: %+v", len(res.LateralEdges), res.LateralEdges)
	}
	for _, e := range res.LateralEdges {
		if e.Confidence != model.PathEvidenced {
			t.Errorf("edge %s (%s -> %s) confidence = %q, want %q", e.ID, e.FromLabel, e.ToLabel, e.Confidence, model.PathEvidenced)
		}
	}

	// 验证重建出完整 4 节点多跳链：203.0.113.55 -> web-01 -> app-01 -> dc-01。
	if len(res.LateralChains) == 0 {
		t.Fatalf("expected at least 1 lateral chain")
	}
	gotChain := strings.Join(res.LateralChains[0].NodeLabels, " -> ")
	wantChain := "203.0.113.55 -> web-01 -> app-01 -> dc-01"
	if gotChain != wantChain {
		t.Errorf("top chain = %q, want %q", gotChain, wantChain)
	}

	// 验证共享指标：哈希、C2 IP、账号 svc_sync。
	hasInd := map[string]bool{}
	for _, ind := range res.SharedIndicators {
		hasInd[ind.Kind+":"+ind.Value] = true
	}
	for _, want := range []string{
		model.IndicatorFileHash + ":" + sharedHash,
		model.IndicatorC2IP + ":198.51.100.77",
		model.IndicatorAccount + ":svc_sync",
	} {
		if !hasInd[want] {
			t.Errorf("missing shared indicator %q in %+v", want, res.SharedIndicators)
		}
	}

	// 验证未扫描内网对端 10.0.1.99。
	if len(res.UnscannedPeers) != 1 || res.UnscannedPeers[0].IP != "10.0.1.99" {
		t.Errorf("UnscannedPeers = %+v, want [10.0.1.99]", res.UnscannedPeers)
	}

	// 验证统一时间线按时间升序排列且带主机名与关联标签。
	if len(res.Timeline) < 4 {
		t.Fatalf("expected >=4 timeline events, got %d", len(res.Timeline))
	}
	for i := 1; i < len(res.Timeline); i++ {
		if res.Timeline[i].Unix < res.Timeline[i-1].Unix {
			t.Errorf("timeline not sorted at %d: %d < %d", i, res.Timeline[i].Unix, res.Timeline[i-1].Unix)
		}
	}
	tagged := 0
	for _, ev := range res.Timeline {
		if len(ev.CorrelationTags) > 0 {
			tagged++
		}
	}
	if tagged == 0 {
		t.Errorf("expected correlation tags on unified timeline events")
	}
}

func TestCorrelateCase_PasswordSpraying(t *testing.T) {
	makeHost := func(name, ip, osName, detail string, eventID int) LoadedScan {
		return LoadedScan{
			SourceFile: name + ".json",
			Result: model.ScanResult{
				Host: model.HostInfo{Hostname: name, OS: osName},
				Connections: []model.Connection{
					{LocalAddr: ip, LocalPort: 22, Status: "LISTEN"},
				},
				EventLogs: []model.EventLogItem{
					{Time: "2026-12-30 09:00:00", Channel: "Security", EventID: eventID, Category: "登录失败爆破", Detail: detail, RiskLevel: model.RiskMedium},
				},
				Summary: model.Summary{MediumCount: 1},
			},
		}
	}
	h1 := makeHost("srv-1", "10.1.0.1", "linux", "Failed password for alice from 198.51.100.9 port 44100 ssh2", 0)
	h2 := makeHost("srv-2", "10.1.0.2", "windows", "登录账号=bob；来源IP=198.51.100.9", 4625)
	h3 := makeHost("srv-3", "10.1.0.3", "windows", "登录账号=charlie；来源IP=198.51.100.9", 4625)

	res := CorrelateCase([]LoadedScan{h1, h2, h3}, nil, CaseOptions{Window: 24 * time.Hour})
	if res.Summary.PasswordSprayCount != 1 {
		t.Fatalf("PasswordSprayCount = %d, want 1", res.Summary.PasswordSprayCount)
	}
	found := false
	for _, ind := range res.SharedIndicators {
		if ind.Kind == model.IndicatorPasswordSpray && ind.Value == "198.51.100.9" {
			found = true
			if len(ind.HostIDs) != 3 {
				t.Errorf("spray host count = %d, want 3", len(ind.HostIDs))
			}
			if ind.RiskLevel != model.RiskHigh {
				t.Errorf("spray risk = %q, want high", ind.RiskLevel)
			}
		}
	}
	if !found {
		t.Fatalf("password spray indicator not found: %+v", res.SharedIndicators)
	}
}

func TestCorrelateCase_CleanHostsNoFalsePositives(t *testing.T) {
	h1 := LoadedScan{
		SourceFile: "clean-1.json",
		Result: model.ScanResult{
			Host: model.HostInfo{Hostname: "clean-1", OS: "linux"},
			Connections: []model.Connection{
				{LocalAddr: "10.0.5.10", LocalPort: 41000, RemoteAddr: "10.0.5.20", RemotePort: 3306, Status: "ESTABLISHED", PID: 10, ProcessName: "app", RiskLevel: model.RiskInfo},
				{LocalAddr: "127.0.0.1", LocalPort: 8080, RemoteAddr: "127.0.0.1", RemotePort: 50000, Status: "ESTABLISHED", PID: 10, ProcessName: "app", RiskLevel: model.RiskInfo},
			},
			Accounts: []model.AccountItem{
				{Username: "root", UID: 0, RiskLevel: model.RiskInfo},
				{Username: "www-data", UID: 33, RiskLevel: model.RiskInfo},
			},
		},
	}
	h2 := LoadedScan{
		SourceFile: "clean-2.json",
		Result: model.ScanResult{
			Host: model.HostInfo{Hostname: "clean-2", OS: "linux"},
			Connections: []model.Connection{
				{LocalAddr: "10.0.5.20", LocalPort: 3306, RemoteAddr: "10.0.5.10", RemotePort: 41000, Status: "ESTABLISHED", PID: 20, ProcessName: "mysqld", RiskLevel: model.RiskInfo},
			},
			Accounts: []model.AccountItem{
				{Username: "root", UID: 0, RiskLevel: model.RiskInfo},
				{Username: "www-data", UID: 33, RiskLevel: model.RiskInfo},
			},
		},
	}

	res := CorrelateCase([]LoadedScan{h1, h2}, nil, CaseOptions{Window: 24 * time.Hour})
	if len(res.LateralEdges) != 0 {
		t.Errorf("clean hosts produced lateral edges: %+v", res.LateralEdges)
	}
	if len(res.LateralChains) != 0 {
		t.Errorf("clean hosts produced lateral chains: %+v", res.LateralChains)
	}
	if len(res.SharedIndicators) != 0 {
		t.Errorf("clean hosts produced shared indicators: %+v", res.SharedIndicators)
	}
	if len(res.UnscannedPeers) != 0 {
		t.Errorf("clean hosts produced unscanned peers: %+v", res.UnscannedPeers)
	}
}

func TestCorrelateCase_InferredOneSidedCommand(t *testing.T) {
	src := LoadedScan{
		SourceFile: "jump.json",
		Result: model.ScanResult{
			Host: model.HostInfo{Hostname: "jump-01", OS: "linux"},
			Connections: []model.Connection{
				{LocalAddr: "10.0.2.10", LocalPort: 22, Status: "LISTEN"},
			},
			CmdHistory: []model.CmdHistoryItem{
				{User: "ops", Shell: "bash", Command: "ssh ops@10.0.2.20", Time: "2026-12-30 11:00:00", RiskLevel: model.RiskMedium},
			},
			Summary: model.Summary{MediumCount: 1},
		},
	}
	dst := LoadedScan{
		SourceFile: "db.json",
		Result: model.ScanResult{
			Host: model.HostInfo{Hostname: "db-01", OS: "linux"},
			Connections: []model.Connection{
				{LocalAddr: "10.0.2.20", LocalPort: 5432, Status: "LISTEN"},
			},
		},
	}

	res := CorrelateCase([]LoadedScan{src, dst}, nil, CaseOptions{Window: 24 * time.Hour})
	if len(res.LateralEdges) != 1 {
		t.Fatalf("expected 1 edge, got %d", len(res.LateralEdges))
	}
	if res.LateralEdges[0].Confidence != model.PathInferred {
		t.Errorf("confidence = %q, want %q", res.LateralEdges[0].Confidence, model.PathInferred)
	}
}

func TestCorrelateCase_IPAmbiguityClockSkewAndCoverageGaps(t *testing.T) {
	h1 := LoadedScan{
		SourceFile: "c1.json",
		Result: model.ScanResult{
			Host: model.HostInfo{Hostname: "node-a", OS: "linux"},
			Connections: []model.Connection{
				{LocalAddr: "172.17.0.2", LocalPort: 80, Status: "LISTEN"},
				{LocalAddr: "10.0.9.10", LocalPort: 50000, RemoteAddr: "10.0.9.20", RemotePort: 22, Status: "ESTABLISHED", PID: 1, ProcessName: "ssh", RiskLevel: model.RiskHigh},
			},
			CmdHistory: []model.CmdHistoryItem{
				{User: "ops", Shell: "bash", Command: "ssh ops@10.0.9.20", Time: "2026-12-30 12:00:00", RiskLevel: model.RiskHigh},
			},
			Coverage: []model.CoverageItem{
				{Dimension: model.DimLogAudit, Status: model.CoverageSkipped},
			},
			Timeouts: []model.TimedOutPart{{Dimension: model.DimFileTimeline, Part: "walk"}},
			Sources: []model.SourceStatus{
				{Dimension: model.DimLogAudit, Source: "/var/log/auth.log", Status: model.SourceNoPermission},
			},
			Runtime: model.RuntimeEnv{Kind: model.EnvContainer, Platform: "Docker", Isolated: true},
			Summary: model.Summary{HighCount: 2},
		},
	}
	h2 := LoadedScan{
		SourceFile: "c2.json",
		Result: model.ScanResult{
			Host: model.HostInfo{Hostname: "node-b", OS: "linux"},
			Connections: []model.Connection{
				{LocalAddr: "172.17.0.2", LocalPort: 80, Status: "LISTEN"},
				{LocalAddr: "10.0.9.20", LocalPort: 22, Status: "LISTEN"},
			},
			EventLogs: []model.EventLogItem{
				// 比 node-a 出站时间早 2 小时，触发 clock_skew 提示。
				{Time: "2026-12-30 10:00:00", Channel: "auth.log", Category: "SSH 成功登录", Detail: "Accepted password for ops from 10.0.9.10 port 50000 ssh2", RiskLevel: model.RiskHigh},
			},
			Summary: model.Summary{HighCount: 1},
		},
	}

	res := CorrelateCase([]LoadedScan{h1, h2}, nil, CaseOptions{Window: 24 * time.Hour})
	scopes := map[string]bool{}
	for _, g := range res.Gaps {
		scopes[g.Scope] = true
	}
	for _, want := range []string{"ip_ambiguity", "host_coverage", "clock_skew"} {
		if !scopes[want] {
			t.Errorf("expected gap scope %q, got gaps: %+v", want, res.Gaps)
		}
	}
}

func TestLoadScanFiles_ErrorsAndDirectory(t *testing.T) {
	dir := t.TempDir()

	validBytes, err := json.Marshal(model.ScanResult{
		Host:     model.HostInfo{Hostname: "host-ok", OS: "linux"},
		ScanTime: "2026-12-30 10:00:00",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ok.json"), validBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "broken.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "empty.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	scans, issues := LoadScanFiles([]string{dir, filepath.Join(dir, "missing.json")})
	if len(scans) != 1 || scans[0].Result.Host.Hostname != "host-ok" {
		t.Fatalf("scans = %+v, want 1 valid scan (host-ok)", scans)
	}
	if len(issues) != 3 {
		t.Fatalf("issues = %d, want 3 (broken.json, empty.json, missing.json): %+v", len(issues), issues)
	}
}

func TestBuildLateralChains_DenseGraphBounded(t *testing.T) {
	const n = 12
	hosts := make([]model.CaseHost, 0, n)
	for i := 0; i < n; i++ {
		hosts = append(hosts, model.CaseHost{
			ID:       fmt.Sprintf("H%d", i+1),
			Hostname: fmt.Sprintf("host-%02d", i+1),
		})
	}
	var edges []model.LateralEdge
	eid := 1
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			if i == j {
				continue
			}
			edges = append(edges, model.LateralEdge{
				ID:         fmt.Sprintf("E%d", eid),
				FromID:     hosts[i].ID,
				FromLabel:  hosts[i].Hostname,
				ToID:       hosts[j].ID,
				ToLabel:    hosts[j].Hostname,
				Technique:  "SSH",
				Confidence: model.PathEvidenced,
				RiskLevel:  model.RiskHigh,
			})
			eid++
		}
	}
	chains := buildLateralChains(hosts, edges)
	if len(chains) == 0 || len(chains) > maxLateralChains {
		t.Fatalf("chains = %d, want 1..%d", len(chains), maxLateralChains)
	}
}

func TestCorrelateCase_WindowExceededDowngradesConfidence(t *testing.T) {
	h1 := LoadedScan{
		SourceFile: "h1.json",
		Result: model.ScanResult{
			Host:     model.HostInfo{Hostname: "jump-01", OS: "linux"},
			ScanTime: "2026-12-30 10:00:00",
			Connections: []model.Connection{
				{LocalAddr: "10.30.0.1", LocalPort: 22, Status: "LISTEN"},
			},
			CmdHistory: []model.CmdHistoryItem{
				{Time: "2026-12-27 10:00:00", User: "ops", Command: "ssh ops@10.30.0.2", RiskLevel: model.RiskHigh},
			},
			Summary: model.Summary{HighCount: 1},
		},
	}
	h2 := LoadedScan{
		SourceFile: "h2.json",
		Result: model.ScanResult{
			Host:     model.HostInfo{Hostname: "srv-02", OS: "linux"},
			ScanTime: "2026-12-30 10:00:00",
			Connections: []model.Connection{
				{LocalAddr: "10.30.0.2", LocalPort: 22, Status: "LISTEN"},
			},
			EventLogs: []model.EventLogItem{
				{Time: "2026-12-30 09:00:00", Channel: "auth.log", Category: "SSH 成功登录", Detail: "Accepted password for ops from 10.30.0.1 port 41111 ssh2", RiskLevel: model.RiskHigh},
			},
			Summary: model.Summary{HighCount: 1},
		},
	}
	res := CorrelateCase([]LoadedScan{h1, h2}, nil, CaseOptions{Window: 24 * time.Hour})
	if len(res.LateralEdges) != 1 {
		t.Fatalf("edges = %d, want 1", len(res.LateralEdges))
	}
	if res.LateralEdges[0].Confidence != model.PathInferred {
		t.Errorf("edge confidence = %s, want inferred when timestamps exceed 24h window", res.LateralEdges[0].Confidence)
	}
}

func TestBuildLateralChains_RejectsBackwardTimeOrder(t *testing.T) {
	hosts := []model.CaseHost{
		{ID: "H1", Hostname: "web-01"},
		{ID: "H2", Hostname: "app-01"},
		{ID: "H3", Hostname: "db-01"},
	}
	t12 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC).Unix()
	t10 := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC).Unix()
	edges := []model.LateralEdge{
		{ID: "E1", FromID: "H1", FromLabel: "web-01", ToID: "H2", ToLabel: "app-01", Technique: "SSH", Confidence: model.PathEvidenced, RiskLevel: model.RiskHigh, FirstUnix: t12, LastUnix: t12},
		{ID: "E2", FromID: "H2", FromLabel: "app-01", ToID: "H3", ToLabel: "db-01", Technique: "SSH", Confidence: model.PathEvidenced, RiskLevel: model.RiskHigh, FirstUnix: t10, LastUnix: t10},
	}
	chains := buildLateralChains(hosts, edges)
	for _, c := range chains {
		if len(c.NodeIDs) == 3 {
			t.Fatalf("unexpected backward-in-time 3-node chain: %+v", c)
		}
	}
}

func TestCorrelateCase_AcceptedServerConnDoesNotReverseDirection(t *testing.T) {
	client := LoadedScan{
		SourceFile: "client.json",
		Result: model.ScanResult{
			Host:     model.HostInfo{Hostname: "web-01", OS: "linux"},
			ScanTime: "2026-12-30 10:00:00",
			Connections: []model.Connection{
				{LocalAddr: "10.40.0.10", LocalPort: 54321, RemoteAddr: "10.40.0.20", RemotePort: 22, Status: "ESTABLISHED", PID: 100, ProcessName: "ssh", RiskLevel: model.RiskMedium},
			},
			Summary: model.Summary{MediumCount: 1},
		},
	}
	server := LoadedScan{
		SourceFile: "server.json",
		Result: model.ScanResult{
			Host:     model.HostInfo{Hostname: "app-01", OS: "linux"},
			ScanTime: "2026-12-30 10:00:00",
			Processes: []model.ProcessInfo{
				{PID: 200, Name: "sshd", RiskLevel: model.RiskHigh},
			},
			Connections: []model.Connection{
				{LocalAddr: "10.40.0.20", LocalPort: 22, Status: "LISTEN", PID: 200, ProcessName: "sshd"},
				{LocalAddr: "10.40.0.20", LocalPort: 22, RemoteAddr: "10.40.0.10", RemotePort: 54321, Status: "ESTABLISHED", PID: 200, ProcessName: "sshd", RiskLevel: model.RiskHigh},
			},
			Summary: model.Summary{HighCount: 1},
		},
	}
	res := CorrelateCase([]LoadedScan{client, server}, nil, CaseOptions{Window: 24 * time.Hour})
	if len(res.LateralEdges) != 1 {
		t.Fatalf("edges = %d, want 1 (no reversed server->client edge): %+v", len(res.LateralEdges), res.LateralEdges)
	}
	e := res.LateralEdges[0]
	if e.FromLabel != "web-01" || e.ToLabel != "app-01" {
		t.Errorf("edge direction = %s -> %s, want web-01 -> app-01", e.FromLabel, e.ToLabel)
	}
}

func TestCorrelateCase_LinuxLoginFailuresBurstsPreserveAllSources(t *testing.T) {
	sprayIP := netip.MustParseAddr("198.51.100.88")
	noiseA := netip.MustParseAddr("203.0.113.10")
	noiseB := netip.MustParseAddr("203.0.113.20")
	ts := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

	makeHost := func(name, lastDetail string, noise netip.Addr) LoadedScan {
		return LoadedScan{
			SourceFile: name + ".json",
			Result: model.ScanResult{
				Host:     model.HostInfo{Hostname: name, OS: "linux"},
				ScanTime: "2026-12-30 10:05:00",
				EventLogs: []model.EventLogItem{
					{
						Time:      "2026-12-30 10:01:00",
						Channel:   "auth",
						Category:  "登录失败 / 爆破",
						Detail:    lastDetail,
						RiskLevel: model.RiskHigh,
						LoginFailures: []model.LoginFailure{
							{Identity: model.LoginIdentity{IP: sprayIP, User: "ops"}, First: ts, Qualified: ts, Last: ts},
							{Identity: model.LoginIdentity{IP: noise, User: "guest"}, First: ts, Last: ts},
						},
					},
				},
				Summary: model.Summary{HighCount: 1},
			},
		}
	}

	h1 := makeHost("lin-1", "Failed password for guest from 203.0.113.10 port 50001 ssh2", noiseA)
	h2 := makeHost("lin-2", "Failed password for guest from 203.0.113.20 port 50002 ssh2", noiseB)
	res := CorrelateCase([]LoadedScan{h1, h2}, nil, CaseOptions{Window: 24 * time.Hour})

	found := false
	for _, ind := range res.SharedIndicators {
		if ind.Kind == model.IndicatorPasswordSpray && ind.Value == "198.51.100.88" {
			found = true
			if ind.RiskLevel != model.RiskHigh {
				t.Errorf("spray risk = %s, want high", ind.RiskLevel)
			}
		}
	}
	if !found {
		t.Fatalf("expected shared password_spray for 198.51.100.88 even when last sampled line differed, got: %+v", res.SharedIndicators)
	}
}

func TestCorrelateCase_MixedTimezoneHostOrder(t *testing.T) {
	// Host A 在 UTC+8 采集：本地时间 18:00:00 == UTC 10:00:00；其 FileTimeline 提供 ModTime/ModUnix 偏移锚点。
	// Host B 在 UTC 采集：UTC 10:05:00 收到来自 Host A 的登录（发生在 Host A 命令 5 分钟后）。
	utc10 := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC).Unix()
	hA := LoadedScan{
		SourceFile: "cst.json",
		Result: model.ScanResult{
			Host:     model.HostInfo{Hostname: "win-cst", OS: "windows"},
			ScanTime: "2026-12-30 18:30:00",
			Connections: []model.Connection{
				{LocalAddr: "10.50.0.1", LocalPort: 445, Status: "LISTEN"},
			},
			FileTimeline: []model.FileTimelineItem{
				{Path: `C:\Temp\a.exe`, ModTime: "2026-12-30 18:00:00", ModUnix: utc10, RiskLevel: model.RiskLow},
			},
			CmdHistory: []model.CmdHistoryItem{
				{Time: "2026-12-30 18:00:00", User: "ops", Command: "ssh ops@10.50.0.2", RiskLevel: model.RiskHigh},
			},
			Summary: model.Summary{HighCount: 1},
		},
	}
	hB := LoadedScan{
		SourceFile: "utc.json",
		Result: model.ScanResult{
			Host:     model.HostInfo{Hostname: "lin-utc", OS: "linux"},
			ScanTime: "2026-12-30 10:30:00",
			Connections: []model.Connection{
				{LocalAddr: "10.50.0.2", LocalPort: 22, Status: "LISTEN"},
			},
			EventLogs: []model.EventLogItem{
				{Time: "2026-12-30T10:05:00Z", Channel: "auth.log", Category: "SSH 成功登录", Detail: "Accepted password for ops from 10.50.0.1 port 51000 ssh2", RiskLevel: model.RiskHigh},
			},
			Summary: model.Summary{HighCount: 1},
		},
	}

	res := CorrelateCase([]LoadedScan{hA, hB}, nil, CaseOptions{Window: 24 * time.Hour})
	for _, g := range res.Gaps {
		if g.Scope == "clock_skew" {
			t.Fatalf("unexpected clock_skew gap when CST (+08:00) host offset is inferred: %+v", g)
		}
	}
	if len(res.Timeline) < 2 {
		t.Fatalf("timeline events = %d, want >= 2", len(res.Timeline))
	}
	if res.Timeline[0].Hostname != "win-cst" || res.Timeline[0].Time != "2026-12-30 10:00:00" {
		t.Errorf("first event = %s (%s), want win-cst (2026-12-30 10:00:00)", res.Timeline[0].Hostname, res.Timeline[0].Time)
	}
	last := res.Timeline[len(res.Timeline)-1]
	if last.Hostname != "lin-utc" || last.Time != "2026-12-30 10:05:00" {
		t.Errorf("last event = %s (%s), want lin-utc (2026-12-30 10:05:00)", last.Hostname, last.Time)
	}
}

func TestCorrelateCase_SkipsPackageConfigHashesKeepsDroppedPayloadHash(t *testing.T) {
	pkgHash := strings.Repeat("b", 64)
	dropHash := strings.Repeat("c", 64)
	localBackdoorHash := strings.Repeat("d", 64)
	localBenignHash := strings.Repeat("e", 64)
	makeHost := func(name string) LoadedScan {
		return LoadedScan{
			SourceFile: name + ".json",
			Result: model.ScanResult{
				Host:     model.HostInfo{Hostname: name, OS: "linux"},
				ScanTime: "2026-12-30 10:00:00",
				FileTimeline: []model.FileTimelineItem{
					{Path: "/etc/pam.d/chsh", SHA256: pkgHash, Timestomp: true, RiskLevel: model.RiskMedium},
					{Path: "/tmp/implant.sh", SHA256: dropHash, Timestomp: false, RiskLevel: model.RiskMedium},
					{
						Path:        "/usr/local/bin/backdoor.sh",
						SHA256:      localBackdoorHash,
						Timestomp:   false,
						RiskLevel:   model.RiskMedium,
						RiskReasons: []string{"近期落地脚本文件(.sh)", "文件名含可疑关键词: backdoor"},
					},
					{
						Path:        "/usr/local/bin/deploy.sh",
						SHA256:      localBenignHash,
						Timestomp:   false,
						RiskLevel:   model.RiskMedium,
						RiskReasons: []string{"近期落地脚本文件(.sh)", "系统可执行目录中的文件近期被修改/新增，疑似二进制被替换/植入（注意系统更新亦会改动）"},
					},
				},
				Summary: model.Summary{MediumCount: 4},
			},
		}
	}
	res := CorrelateCase([]LoadedScan{makeHost("h1"), makeHost("h2")}, nil, CaseOptions{Window: 24 * time.Hour})
	got := map[string]bool{}
	for _, ind := range res.SharedIndicators {
		if ind.Kind == model.IndicatorFileHash {
			got[ind.Value] = true
		}
	}
	if len(got) != 2 || !got[dropHash] || !got[localBackdoorHash] || got[pkgHash] || got[localBenignHash] {
		t.Fatalf("shared file_hash = %v, want /tmp and suspicious /usr/local/bin hashes only", got)
	}

	// 跨主机同名改路径场景：h1 上为高危载荷，h2 上以普通名字落在 /usr/local/bin（仅 medium），仍应命中共享恶意哈希。
	renamedHash := strings.Repeat("f", 64)
	h1 := LoadedScan{
		SourceFile: "r1.json",
		Result: model.ScanResult{
			Host:     model.HostInfo{Hostname: "r1", OS: "linux"},
			ScanTime: "2026-12-30 10:00:00",
			FileTimeline: []model.FileTimelineItem{
				{Path: "/tmp/backdoor.sh", SHA256: renamedHash, RiskLevel: model.RiskHigh},
			},
			Summary: model.Summary{HighCount: 1},
		},
	}
	h2 := LoadedScan{
		SourceFile: "r2.json",
		Result: model.ScanResult{
			Host:     model.HostInfo{Hostname: "r2", OS: "linux"},
			ScanTime: "2026-12-30 10:05:00",
			FileTimeline: []model.FileTimelineItem{
				{
					Path:        "/usr/local/bin/helper.sh",
					SHA256:      renamedHash,
					RiskLevel:   model.RiskMedium,
					RiskReasons: []string{"近期落地脚本文件(.sh)", "系统可执行目录中的文件近期被修改/新增"},
				},
			},
			Summary: model.Summary{MediumCount: 1},
		},
	}
	res2 := CorrelateCase([]LoadedScan{h1, h2}, nil, CaseOptions{Window: 24 * time.Hour})
	foundRenamed := false
	for _, ind := range res2.SharedIndicators {
		if ind.Kind == model.IndicatorFileHash && ind.Value == renamedHash && len(ind.HostIDs) == 2 {
			foundRenamed = true
		}
	}
	if !foundRenamed {
		t.Fatalf("expected high-risk hash %s on r1 to correlate with medium /usr/local/bin copy on r2", renamedHash)
	}
}

func TestCorrelateCase_IISW3CWebLogStaysUTCOnNonUTCHost(t *testing.T) {
	utc10 := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC).Unix()
	iisHost := LoadedScan{
		SourceFile: "iis-cst.json",
		Result: model.ScanResult{
			Host:     model.HostInfo{Hostname: "iis-cst", OS: "windows"},
			ScanTime: "2026-12-30 18:30:00",
			FileTimeline: []model.FileTimelineItem{
				{Path: `C:\Temp\a.exe`, ModTime: "2026-12-30 18:00:00", ModUnix: utc10, RiskLevel: model.RiskLow},
			},
			WebLogs: []model.WebLogItem{
				{
					Source:     `C:\inetpub\logs\LogFiles\W3SVC1\u_ex261230.log`,
					ClientIP:   "198.51.100.77",
					Hits:       10,
					SamplePath: "/shell.aspx",
					SampleTime: "2026-12-30 10:02:00",
					RiskLevel:  model.RiskHigh,
				},
			},
			Summary: model.Summary{HighCount: 1},
		},
	}
	res := CorrelateCase([]LoadedScan{iisHost}, nil, CaseOptions{Window: 24 * time.Hour})
	if len(res.LateralEdges) != 1 {
		t.Fatalf("edges = %d, want 1", len(res.LateralEdges))
	}
	if res.LateralEdges[0].FirstTime != "2026-12-30 10:02:00" {
		t.Errorf("IIS W3C edge FirstTime = %q, want UTC 2026-12-30 10:02:00 (not shifted by host +08:00)", res.LateralEdges[0].FirstTime)
	}
}
