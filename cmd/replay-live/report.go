package main

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"

	"guardian/model"
)

type finding struct {
	kind, title, location, evidence string
	risk                            model.RiskLevel
}

func findings(result model.ScanResult) []finding {
	var out []finding
	add := func(kind, title, location, evidence string, risk model.RiskLevel) {
		switch risk {
		case model.RiskLow, model.RiskMedium, model.RiskHigh:
			out = append(out, finding{kind, title, location, evidence, risk})
		}
	}
	reasons := func(r []string) string { return strings.Join(r, "; ") }
	for _, p := range result.Processes {
		add("process", p.Name, p.Exe, reasons(p.RiskReasons), p.RiskLevel)
	}
	for _, c := range result.Connections {
		endpoint := fmt.Sprintf("%s:%d", c.LocalAddr, c.LocalPort)
		add("connection", c.Proto+" "+endpoint+" "+c.Status, endpoint, reasons(c.RiskReasons), c.RiskLevel)
	}
	for _, p := range result.Persistence {
		add(p.Category, p.Name, p.Location, p.Command+" — "+reasons(p.RiskReasons), p.RiskLevel)
	}
	for _, a := range result.Accounts {
		add("account", a.Username, "", reasons(a.RiskReasons), a.RiskLevel)
	}
	for _, e := range result.EventLogs {
		add("event", e.Category, e.Channel, e.Detail, e.RiskLevel)
	}
	for _, f := range result.FileTimeline {
		add("file timeline", f.Path, f.Path, reasons(f.RiskReasons), f.RiskLevel)
	}
	for _, w := range result.WebLogs {
		add("web log", w.ClientIP, w.Source, w.SamplePath+" — "+reasons(w.RiskReasons), w.RiskLevel)
	}
	for _, h := range result.CmdHistory {
		add("shell history", h.User, h.Source, h.Command+" — "+reasons(h.RiskReasons), h.RiskLevel)
	}
	for _, i := range result.Integrity {
		add("integrity", i.Path, i.Path, i.Issue, i.RiskLevel)
	}
	for _, h := range result.RuleHits {
		add("rule hit", h.Rule, h.Path, h.Matched, h.RiskLevel)
	}
	for _, a := range result.ExecArtifacts {
		add("execution artifact", a.Name, a.Source, a.Detail, a.RiskLevel)
	}
	for _, n := range result.NetRecon {
		add("network reconnaissance", n.Kind+" "+n.Value, "", n.Detail, n.RiskLevel)
	}
	return out
}

type technique struct {
	name, kind, title, location, evidence string
}

var techniques = []technique{
	{name: "Cron persistence", kind: "cron", location: "/etc/cron.d/replay-canary"},
	{name: "Systemd service", location: "/etc/systemd/system/replay-canary.service", evidence: ".replay_canary_svc"},
	{name: "SSH authorized keys", location: "/root/.ssh/authorized_keys"},
	{name: "Shell profile persistence", location: "/etc/profile.d/replay-canary.sh"},
	{name: "LD preload", kind: "ld.so.preload", location: "/etc/ld.so.preload", evidence: "libreplay_canary.so"},
	{name: "Duplicate UID 0 account", kind: "account", title: "replayroot"},
	{name: "Sudoers rule", location: "/etc/sudoers.d/replay-canary"},
	{name: "SUID executable", kind: "SUID/SGID", title: ".replay_suid", evidence: "/tmp/.replay_suid"},
	{name: "Suspicious /tmp process", kind: "process", location: "/tmp/.replay_worker"},
	{name: "Loopback TCP listener", kind: "connection", title: "tcp 127.0.0.1:4444 LISTEN"},
	{name: "Cloud credential file", location: "/root/.aws/credentials"},
	{name: "Credential-access history", kind: "shell history", location: "/root/.bash_history", evidence: "T1552.005"},
	{name: "Log-clearing history", kind: "shell history", location: "/root/.bash_history", evidence: "清除痕迹"},
	{name: "PHP webshell signature", kind: "Webshell", title: "canary.php", location: "/var/www/html", evidence: "Webshell 危险特征"},
	{name: "Web access log", kind: "web log", title: "198.51.100.20", location: "/var/log/nginx/access.log", evidence: "请求含攻击特征"},
}

func (t technique) matches(f finding) bool {
	return (t.kind == "" || t.kind == f.kind) &&
		(t.title == "" || t.title == f.title) &&
		(t.location == "" || t.location == f.location) &&
		strings.Contains(f.evidence, t.evidence) &&
		f.kind != "file timeline"
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

func printReport(w io.Writer, clean, canary model.ScanResult) {
	fmt.Fprintln(w, "Guardian live replay (isolated Linux canaries)")
	fmt.Fprintf(w, "Clean-host false alarms: High=%d Medium=%d\n", clean.Summary.HighCount, clean.Summary.MediumCount)
	var titles []string
	for _, f := range findings(clean) {
		if f.risk == model.RiskHigh || f.risk == model.RiskMedium {
			titles = append(titles, fmt.Sprintf("  [%s] %s: %s", f.risk, f.kind, oneLine(f.title)))
		}
	}
	slices.Sort(titles)
	for _, title := range titles {
		fmt.Fprintln(w, title)
	}
	fmt.Fprintln(w, "\nCanary detection (risk-flagged findings only):")
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "Technique\tStatus\tMatched finding")
	observed := findings(canary)
	detected := 0
	for _, t := range techniques {
		if i := slices.IndexFunc(observed, t.matches); i >= 0 {
			f := observed[i]
			fmt.Fprintf(table, "%s\tDETECTED\t[%s] %s: %s (%s)\n", t.name, f.risk, f.kind, oneLine(f.title), oneLine(f.evidence))
			detected++
		} else {
			fmt.Fprintf(table, "%s\tMISSED\t—\n", t.name)
		}
	}
	_ = table.Flush()
	fmt.Fprintf(w, "Detection rate: %d / %d (%.2f%%)\n", detected, len(techniques), 100*float64(detected)/float64(len(techniques)))
}
