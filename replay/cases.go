package replay

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"guardian/collector/cloud"
	"guardian/collector/host"
	"guardian/collector/memshell"
	"guardian/collector/middleware"
	"guardian/collector/shared"
	"guardian/ioc"
	"guardian/model"
	"guardian/scan"
)

const (
	webshell    = "Webshell"
	webLogs     = "Web logs"
	cloudAudit  = "Cloud audit"
	credentials = "Cloud credentials"
	iocMatching = "IOC matching"
	ruleEngine  = "Rule engine"
	correlation = "Correlation"
	intrusion   = "Intrusion path"
	fixtureDays = 1
	fixtureIP   = "192.0.2.7"
	fixtureHost = "beacon.example"
)

// DefaultSuite replays inert evidence; it does not run scripts, send requests,
// look for live credentials, or scan the host.
func DefaultSuite() Suite {
	attack := func(id, name, category, tactic string, level model.RiskLevel, expect string, run func(string) ([]Finding, error)) Case {
		return Case{ID: id, Name: name, Category: category, Kind: CaseAttack, Tactic: tactic, MinSeverity: level, ExpectSubstr: expect, Run: run}
	}
	benign := func(id, name, category string, run func(string) ([]Finding, error)) Case {
		return Case{ID: id, Name: name, Category: category, Kind: CaseBenign, Run: run}
	}
	high, medium := model.RiskHigh, model.RiskMedium
	now := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	denied := benign("audit-denied", "Denied security group change", cloudAudit, auditFixture(now, "",
		`{"eventName":"AuthorizeSecurityGroup","errorCode":"AccessDenied"}`))
	// The collector intentionally reports denied changes at medium, not high.
	denied.MinSeverity = high
	return Suite{Cases: []Case{
		attack("php-marker", "PHP webshell marker", webshell, "Persistence", high, "eval(", shellFixture(map[string]string{
			"signature.php": "<?php /* inert fixture signature: eval( */ ?>",
		})),
		attack("jsp-marker", "JSP webshell marker", webshell, "Persistence", high, "runtime.getruntime", shellFixture(map[string]string{
			"signature.jsp": "<%-- inert fixture signature: runtime.getruntime --%>",
		})),
		benign("normal-site", "Normal PHP, JSP and HTML", webshell, shellFixture(map[string]string{
			"home.php": "<?php echo 'Welcome'; ?>", "about.jsp": "<p>About</p>", "index.html": "<p>Welcome</p>",
		})),
		attack("access-sqli", "SQL injection signature in a recorded request", webLogs, "Initial Access", medium, "union+select",
			accessFixture(now, accessLine{"GET", "/demo?sample=union+select", 400, "TestBrowser"})),
		attack("access-traversal", "Traversal marker in a recorded request", webLogs, "Initial Access", medium, "..%2f",
			accessFixture(now, accessLine{"GET", "/demo?sample=..%2f", 400, "TestBrowser"})),
		attack("access-scanner", "Scanner user agent in a recorded request", webLogs, "Reconnaissance", high, "扫描/攻击工具",
			accessFixture(now, accessLine{"GET", "/demo", 404, "nikto-fixture"})),
		attack("access-post", "Webshell POST marker in a recorded request", webLogs, "Execution", medium, "webshell",
			accessFixture(now, accessLine{"POST", "/demo/webshell-marker", 403, "TestBrowser"})),
		attack("error-webshell", "Webshell signature in a recorded error", webLogs, "Execution", medium, "webshell",
			errorFixture(now, "[error] inert webshell marker")),
		benign("normal-traffic", "Normal 200/304 traffic and application error", webLogs, func(dir string) ([]Finding, error) {
			findings, err := accessFixture(now, accessLine{"GET", "/home", 200, "TestBrowser"},
				accessLine{"GET", "/style.css", 304, "TestBrowser"})(dir)
			if err != nil {
				return nil, err
			}
			errorFindings, err := errorFixture(now, "[error] missing template for /home")(dir)
			return append(findings, errorFindings...), err
		}),
		attack("audit-iam", "CloudTrail IAM credential creation", cloudAudit, "Persistence", high, "CreateAccessKey",
			auditFixture(now, "Records", `{"eventName":"CreateAccessKey","userIdentity":{"userName":"fixture-operator"}}`)),
		attack("audit-public-bucket", "ActionTrail public bucket policy", cloudAudit, "Collection", high, "公开访问授权",
			auditFixture(now, "Events", `{"eventName":"PutBucketPolicy","requestParameters":{"bucketPolicy":{"Statement":[{"Effect":"Allow","Principal":"*"}]}}}`)),
		benign("audit-read-only", "Read-only CloudTrail event", cloudAudit,
			auditFixture(now, "Records", `{"eventName":"ListBuckets","readOnly":true}`)),
		denied,
		attack("credential-aws", "Exposed AWS credentials file", credentials, "Credential Access", medium, ".aws/credentials",
			credentialFixture(".aws/credentials", "[default]\naws_access_key_id = replay-fixture-not-a-key\n")),
		attack("credential-kube", "Exposed kubeconfig", credentials, "Credential Access", medium, ".kube/config",
			credentialFixture(".kube/config", "users:\n- name: fixture\n  user:\n    token: replay-fixture-not-a-token\n")),
		attack("credential-cloud", "Exposed Tencent CLI credentials file", credentials, "Credential Access", medium, ".tccli",
			credentialFixture(".tccli/default.credential", "{}")),
		benign("normal-home", "Home without credential files", credentials, credentialFixture("notes.txt", "fixture notes")),
		attack("ioc-match", "Matching IP, domain and hash", iocMatching, "Command and Control", high, "IP, domain and hash",
			iocFixture(false, false)),
		benign("ioc-near-match", "Non-matching IP, domain and hash", iocMatching, iocFixture(true, false)),
		benign("ioc-allow", "Whitelisted IP, domain and hash", iocMatching, iocFixture(false, true)),
		attack("rule-markers", "Inert payload with string, hex and regex markers", ruleEngine, "Execution", high, "ReplayMarkers",
			ruleFixture("fixture-marker\nREPLAY-BYTES\nid=2048\n")),
		benign("rule-partial", "Ordinary content with one matching marker", ruleEngine, ruleFixture("fixture-marker\nid=none\n")),
		attack("correlation-ssh", "SSH login burst, success and account creation", correlation, "Persistence", high, "爆破成功并新建后门账号",
			correlationFixture(sshEvidence(now))),
		attack("correlation-windows", "Windows failed and successful logon from the same source", correlation, "Initial Access", high, "Windows 疑似爆破成功入侵",
			correlationFixture(windowsEvidence(now, false))),
		attack("correlation-windows-c2", "Windows process with memory and network anomalies", correlation, "Command and Control", high, "Windows 内存注入/C2通道",
			correlationFixture(windowsEvidence(now, false))),
		benign("correlation-unrelated", "Unrelated Windows logons", correlation, correlationFixture(windowsEvidence(now, true))),
		attack("path-web", "Web request, file, process and callback", intrusion, "Command and Control", high, "entry → payload → execution → impact",
			pathFixture(pathEvidence(now, high))),
		benign("path-normal", "Normal web request, process and connection", intrusion, pathFixture(pathEvidence(now, model.RiskInfo))),
	}}
}

func writeFixture(dir, name, content string, mode os.FileMode) (string, error) {
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		return "", err
	}
	return path, nil
}

func persistenceFindings(items []model.PersistenceItem) []Finding {
	var out []Finding
	for _, item := range items {
		out = append(out, Finding{Title: item.Name, Category: item.Category, Detail: strings.Join(item.RiskReasons, "; "), Severity: item.RiskLevel})
	}
	return out
}

func eventFindings(items []model.EventLogItem) []Finding {
	var out []Finding
	for _, item := range items {
		out = append(out, Finding{Title: item.Category, Category: item.Channel,
			Detail: item.Detail + " " + strings.Join(item.RiskReasons, "; "), Severity: item.RiskLevel})
	}
	return out
}

func shellFixture(files map[string]string) func(string) ([]Finding, error) {
	return func(dir string) ([]Finding, error) {
		// Replay signature checks without the separate signal for recently changed files.
		modified := time.Now().AddDate(0, 0, -60)
		for name, content := range files {
			path, err := writeFixture(dir, name, content, 0o600)
			if err != nil {
				return nil, err
			}
			if err := os.Chtimes(path, modified, modified); err != nil {
				return nil, err
			}
		}
		return persistenceFindings(middleware.ScanWebshellDir(dir)), nil
	}
}

type accessLine struct {
	method, path string
	status       int
	userAgent    string
}

func accessFixture(now time.Time, lines ...accessLine) func(string) ([]Finding, error) {
	return func(dir string) ([]Finding, error) {
		var log strings.Builder
		for _, line := range lines {
			fmt.Fprintf(&log, "%s - - [%s] \"%s %s HTTP/1.1\" %d 0 \"-\" %q\n",
				fixtureIP, now.Format("02/Jan/2006:15:04:05 -0700"), line.method, line.path, line.status, line.userAgent)
		}
		path, err := writeFixture(dir, "access.log", log.String(), 0o600)
		if err != nil {
			return nil, err
		}
		var out []Finding
		for _, item := range middleware.ScanWebAccessLogs(fixtureDays, []string{path}) {
			out = append(out, Finding{Title: item.ClientIP, Category: "web-access",
				Detail: item.SamplePath + " " + strings.Join(item.RiskReasons, "; "), Severity: item.RiskLevel})
		}
		return out, nil
	}
}

func errorFixture(now time.Time, message string) func(string) ([]Finding, error) {
	return func(dir string) ([]Finding, error) {
		path, err := writeFixture(dir, "error.log", now.Format(time.RFC3339)+" "+message+"\n", 0o600)
		if err != nil {
			return nil, err
		}
		return eventFindings(middleware.ScanWebErrorLogs(fixtureDays, []string{path})), nil
	}
}

func auditFixture(now time.Time, wrapper, event string) func(string) ([]Finding, error) {
	return func(dir string) ([]Finding, error) {
		event := fmt.Sprintf("{\"eventTime\":%q,%s", now.Format(time.RFC3339), strings.TrimPrefix(event, "{"))
		name := "audit.jsonl"
		if wrapper != "" {
			name = "audit.json"
			event = fmt.Sprintf("{%q:[%s]}", wrapper, event)
		}
		path, err := writeFixture(dir, name, event+"\n", 0o600)
		if err != nil {
			return nil, err
		}
		return eventFindings(cloud.CollectAudit(path, fixtureDays)), nil
	}
}

func credentialFixture(name, content string) func(string) ([]Finding, error) {
	return func(dir string) ([]Finding, error) {
		path, err := writeFixture(dir, name, content, 0o644)
		if err != nil {
			return nil, err
		}
		if err := os.Chmod(path, 0o644); err != nil {
			return nil, err
		}
		homes := []string{dir}
		items := append(cloud.CollectCredentialFiles(homes, true), host.ScanHomeCredentialFiles(homes)...)
		return persistenceFindings(items), nil
	}
}

func iocFixture(nearMatch, allow bool) func(string) ([]Finding, error) {
	return func(string) ([]Finding, error) {
		hash := strings.Repeat("a", 64)
		set := ioc.Parse(strings.Join([]string{fixtureIP, fixtureHost, hash}, "\n"))
		ip, domain, fileHash := fixtureIP, fixtureHost, hash
		if nearMatch {
			ip, domain, fileHash = fixtureIP+"0", "beacon-test.example", hash[:63]+"b"
		}
		result := model.ScanResult{
			Connections: []model.Connection{{RemoteAddr: ip}},
			CmdHistory:  []model.CmdHistoryItem{{Command: "observed peer " + ip}},
			Processes: []model.ProcessInfo{
				{Name: "domain check", Cmdline: "observed name: " + domain},
				{Name: "hash check", SHA256: fileHash},
			},
		}
		ioc.Annotate(&result, set)
		if allow {
			ioc.ApplyWhitelist(&result, set)
		}
		var out []Finding
		for _, item := range result.Processes {
			out = append(out, Finding{Title: item.Name, Category: iocMatching, Detail: strings.Join(item.RiskReasons, "; "), Severity: item.RiskLevel})
		}
		command := result.CmdHistory[0]
		out = append(out, Finding{Title: "IP text check", Category: iocMatching, Detail: strings.Join(command.RiskReasons, "; "), Severity: command.RiskLevel})
		c := result.Connections[0]
		out = append(out, Finding{Title: "IP check", Category: iocMatching, Detail: strings.Join(c.RiskReasons, "; "), Severity: c.RiskLevel})
		if c.RiskLevel == model.RiskHigh && command.RiskLevel == model.RiskHigh &&
			result.Processes[0].RiskLevel == model.RiskHigh && result.Processes[1].RiskLevel == model.RiskHigh {
			out = append(out, Finding{Title: "Matched IP, domain and hash", Category: iocMatching, Severity: model.RiskHigh})
		}
		return out, nil
	}
}

func ruleFixture(content string) func(string) ([]Finding, error) {
	return func(dir string) ([]Finding, error) {
		if _, err := writeFixture(dir, "sample.php", content, 0o600); err != nil {
			return nil, err
		}
		rules := memshell.ParseRules(`[ReplayMarkers|Fixtures|3]
str:fixture-marker
hex:52 45 50 4c 41 59 2d 42 59 54 45 53
re:id=[0-9]{4}`)
		var out []Finding
		for _, item := range memshell.ScanRuleDirs([]string{dir}, rules) {
			out = append(out, Finding{Title: item.Rule, Category: item.Family, Detail: item.Matched, Severity: item.RiskLevel})
		}
		return out, nil
	}
}

func sshEvidence(now time.Time) model.ScanResult {
	return model.ScanResult{
		Host: model.HostInfo{OS: "linux"},
		EventLogs: []model.EventLogItem{
			{Channel: "btmp", Time: now.Format(time.RFC3339), Detail: fixtureIP + " root 10 次"},
			{Channel: "wtmp", Time: now.Add(time.Minute).Format(time.RFC3339), Category: "登录成功会话", Detail: "root @ " + fixtureIP},
			{Channel: "auditd", Time: now.Add(2 * time.Minute).Format(time.RFC3339), Category: "新建用户",
				Detail: `acct="fixture-operator" addr=` + fixtureIP + " auid=0"},
		},
		Accounts: []model.AccountItem{{Username: "root", UID: 0}},
	}
}

func windowsEvidence(now time.Time, unrelated bool) model.ScanResult {
	source := "登录账号=fixture；来源IP=" + fixtureIP
	success := source
	if unrelated {
		success = "登录账号=other；来源IP=192.0.2.8"
	}
	result := model.ScanResult{
		Host: model.HostInfo{OS: "windows"},
		EventLogs: []model.EventLogItem{
			{Channel: "Security", EventID: 4625, Time: now.Format(shared.WinLogonTimeLayout), Detail: source + "；failed", RiskScore: 50},
			{Channel: "Security", EventID: 4624, Time: now.Add(2 * time.Minute).Format(shared.WinLogonTimeLayout), Detail: success + "；success"},
		},
	}
	if !unrelated {
		result.Processes = []model.ProcessInfo{{PID: 42, Name: "lsass.exe", RiskLevel: model.RiskHigh,
			RiskReasons: []string{"reflective PE"}}}
		result.Connections = []model.Connection{{PID: 42, ProcessName: "lsass.exe", RemoteAddr: "198.51.100.3",
			RemotePort: 443, RiskLevel: model.RiskMedium}}
	}
	return result
}

func correlationFixture(result model.ScanResult) func(string) ([]Finding, error) {
	return func(string) ([]Finding, error) {
		return eventFindings(scan.CollectCorrelations(&result)), nil
	}
}

func pathEvidence(now time.Time, risk model.RiskLevel) model.ScanResult {
	const marker = "/srv/site/uploads/fixture.php"
	return model.ScanResult{
		Host: model.HostInfo{OS: "linux"},
		WebLogs: []model.WebLogItem{{Source: "access.log", ClientIP: fixtureIP,
			SamplePath: "/uploads/fixture.php", SampleTime: now.Format(time.RFC3339), RiskLevel: risk}},
		Persistence: []model.PersistenceItem{{Category: "Webshell", Name: "fixture.php", Command: marker,
			ModUnix: now.Add(time.Minute).Unix(), RiskLevel: risk}},
		Processes: []model.ProcessInfo{{PID: 21, Name: "web-worker", RiskLevel: model.RiskInfo},
			{PID: 42, PPID: 21, Name: "interpreter", Cmdline: "interpreter " + marker,
				CreateTime: now.Add(2 * time.Minute).UnixMilli(), RiskLevel: risk}},
		Connections: []model.Connection{{PID: 42, Proto: "tcp", RemoteAddr: fixtureIP, RemotePort: 443, RiskLevel: risk}},
	}
}

func pathFixture(result model.ScanResult) func(string) ([]Finding, error) {
	return func(string) ([]Finding, error) {
		graph := scan.BuildIntrusionPath(&result)
		nodes := make(map[string]model.PathNode, len(graph.Nodes))
		for _, node := range graph.Nodes {
			nodes[node.ID] = node
		}
		var out []Finding
		for _, chain := range graph.Chains {
			for _, route := range append([][]string{chain.NodeIDs}, chain.Branches...) {
				var stages, labels []string
				level := model.RiskInfo
				for _, id := range route {
					n := nodes[id]
					stages, labels = append(stages, n.Stage), append(labels, n.Label)
					if riskRank(n.RiskLevel) > riskRank(level) {
						level = n.RiskLevel
					}
				}
				out = append(out, Finding{Title: strings.Join(stages, " → "), Category: intrusion,
					Detail: strings.Join(labels, " → "), Severity: level})
			}
		}
		return out, nil
	}
}
