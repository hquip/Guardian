package mail

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/model"
)

func putMailFile(t *testing.T, root, rel, content string) string {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

func mailFixtures(t *testing.T) mailRoots {
	t.Helper()
	base := t.TempDir()
	return mailRoots{
		exchange: []string{filepath.Join(base, "Exchange")}, iis: filepath.Join(base, "inetpub"),
		postfix: filepath.Join(base, "postfix"), aliases: filepath.Join(base, "aliases"),
		spool: filepath.Join(base, "spool"), postfixLogs: []string{filepath.Join(base, "mail.log")},
		zimbra: filepath.Join(base, "zimbra"), coremail: filepath.Join(base, "coremail"),
	}
}

var mailTestNow = time.Date(2025, 1, 2, 12, 0, 0, 0, time.UTC)

func TestMailSlidingBurst(t *testing.T) {
	for _, tc := range []struct {
		kind, category string
		count          int
	}{
		{"auth", "认证失败突增", authThreshold},
		{"relay", "中继拒绝突增", authThreshold},
		{"sent", "发信突增", sendThreshold},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			for _, recent := range []int{tc.count - 1, tc.count} {
				c := mailCheck{product: "Postfix"}
				s := mailSignals{check: &c}
				key := "192.0.2.1"
				s.add(logRow{at: mailTestNow.Add(-2 * time.Hour)}, key, tc.kind, 1)
				s.add(logRow{at: mailTestNow.Add(-61 * time.Minute)}, key, tc.kind, recent-2)
				s.add(logRow{at: mailTestNow.Add(-59 * time.Minute)}, key, tc.kind, 1)
				s.add(logRow{at: mailTestNow.Add(-58 * time.Minute)}, key, tc.kind, 1)
				if tc.kind == "auth" {
					s.add(logRow{at: mailTestNow.Add(-time.Minute)}, key, "success", 1)
				}
				s.report()
				want := 0
				if recent == tc.count {
					want = 1
					if tc.kind == "auth" {
						want++
					}
				}
				if len(c.events) != want {
					t.Fatalf("%d recent events: want %d findings, got %+v", recent, want, c.events)
				}
				if want > 0 && c.events[0].Category != "Postfix "+tc.category {
					t.Errorf("unexpected burst finding: %+v", c.events[0])
				}
				if want == 2 && c.events[1].Category != "Postfix 疑似爆破后认证成功" {
					t.Errorf("unexpected auth finding: %+v", c.events[1])
				}
			}
		})
	}
}

func agentXML(assembly, factory, enabled string) string {
	return fmt.Sprintf(`<configuration><mexRuntime><agentList><agent name="Test" enabled="%s" assemblyPath="%s" classFactory="%s"/></agentList></mexRuntime></configuration>`, enabled, assembly, factory)
}

func TestExchangeFrontEndTransportAgents(t *testing.T) {
	for _, enabled := range []string{"true", "false"} {
		t.Run(enabled, func(t *testing.T) {
			r := mailFixtures(t)
			path := putMailFile(t, r.exchange[0], "TransportRoles/Shared/fetagents.config", agentXML("Bin/unknown.dll", "Unknown.Factory", enabled))
			tr := model.NewSourceTracker()
			got := collectCompromise(r, tr.Scope(model.DimPersistence, Part))
			if enabled == "true" {
				if len(got) != 1 || got[0].Location != path || got[0].RiskLevel != model.RiskHigh {
					t.Fatalf("front end agent findings: %+v", got)
				}
			} else if len(got) != 0 {
				t.Fatalf("disabled agent flagged: %+v", got)
			}
			for _, source := range tr.List() {
				if source.Source == path && source.Status == model.SourceRead {
					return
				}
			}
			t.Fatalf("missing front end agent file source status: %+v", tr.List())
		})
	}
}

func TestExchangeAdminAuditDisableParameter(t *testing.T) {
	for _, tc := range []struct {
		params string
		want   bool
	}{
		{"-AdminAuditLogEnabled $false", true},
		{"-AdminAuditLogEnabled false", true},
		{"-AdminAuditLogEnabled:$False", true},
		{`"AdminAuditLogEnabled=False"`, true},
		{"-AdminAuditLogEnabled $true -Confirm:$false", false},
		{"-AdminAuditLogEnabled true -WhatIf false", false},
		{"-OtherAdminAuditLogEnabled false", false},
		{"-AdminAuditLogEnabled false-positive", false},
		{"-AdminAuditLogEnabled", false},
		{"", false},
	} {
		t.Run(tc.params, func(t *testing.T) {
			c := mailCheck{product: "Exchange"}
			c.exchangeAudit(logRow{text: "Set-AdminAuditLogConfig " + tc.params})
			if tc.want {
				if len(c.events) != 1 || c.events[0].Category != "Exchange 关闭管理员审计" {
					t.Fatalf("missing audit disabled finding: %+v", c.events)
				}
			} else if len(c.events) != 0 {
				t.Errorf("unexpected audit disabled finding: %+v", c.events)
			}
		})
	}
}

func TestMailClean(t *testing.T) {
	r := mailFixtures(t)
	putMailFile(t, r.exchange[0], "TransportRoles/Shared/agents.config", agentXML("Bin/Microsoft.Exchange.Test.dll", "Microsoft.Exchange.Test.Factory", "true"))
	putMailFile(t, r.exchange[0], "FrontEnd/HttpProxy/owa/auth/login.aspx", "<% var address = Request.Item[0]; %>")
	putMailFile(t, r.iis, "logs/LogFiles/W3SVC1/u_ex.log", "2025-01-02 11:21:00 GET /owa/auth/logon.aspx 200")
	putMailFile(t, r.postfix, "main.cf", "mynetworks = 127.0.0.0/8\nsmtpd_relay_restrictions = permit_mynetworks,\n reject_unauth_destination, permit")
	putMailFile(t, r.postfix, "master.cf", "smtp inet n - n - - smtpd")
	putMailFile(t, filepath.Dir(r.aliases), filepath.Base(r.aliases), "postmaster: root")
	putMailFile(t, filepath.Dir(r.postfixLogs[0]), filepath.Base(r.postfixLogs[0]), "Jan  2 11:21:00 mx postfix/smtpd[424]: 4D2AB2: client=localhost[127.0.0.1], sasl_username=test")
	putMailFile(t, r.zimbra, "jetty/webapps/zimbra/index.jsp", "<%= request.getParameter(\"name\") %>")
	putMailFile(t, r.zimbra, "log/audit.log", "2025-01-02 11:21:00,123 INFO [ip=192.0.2.5;] security - cmd=Auth; account=a@example.test;")
	putMailFile(t, r.coremail, "conf/coremail.cf", "TrustIP=127.0.0.1\nAlwaysBcc=false\n")
	putMailFile(t, r.coremail, "logs/mta_normal.log", "2025-01-02 11:21:00 ip=192.0.2.3 login ok")
	tracker := model.NewSourceTracker()
	if got := collectCompromise(r, tracker.Scope(model.DimPersistence, Part)); len(got) != 0 {
		t.Errorf("clean persistence findings: %+v", got)
	}
	if got := collectLogs(r, 2, mailTestNow, tracker.Scope(model.DimLogAudit, PartLog)); len(got) != 0 {
		t.Errorf("clean log findings: %+v", got)
	}
	logs := 0
	for _, source := range tracker.List() {
		if source.Status == model.SourceRead && source.Part == PartLog && strings.HasSuffix(source.Source, ".log") {
			logs++
		}
	}
	if logs != 4 {
		t.Errorf("read %d product logs, want 4: %+v", logs, tracker.List())
	}
}

func TestMailCompromised(t *testing.T) {
	r := mailFixtures(t)
	putMailFile(t, r.exchange[0], "TransportRoles/Shared/agents.config", agentXML(`C:\Users\Public\agent.dll`, "Unknown.Factory", "true"))
	putMailFile(t, r.exchange[0], "FrontEnd/HttpProxy/ecp/auth/existing.aspx", "<% Request.Item; Process.Start; %>")
	putMailFile(t, r.iis, "logs/LogFiles/W3SVC1/u_ex.log", "2025-01-02 11:05:00 X-AnonResource-Backend\n2024-12-20 10:30:00 X-BEResource\n")
	putMailFile(t, r.exchange[0], "Logging/AdminAuditLog/audit.xml", `<SearchResults>
<Event Cmdlet="Set-AdminAuditLogConfig" RunDate="2025-01-02T11:00:00Z" Succeeded="true"><CmdletParameters><Parameter Name="AdminAuditLogEnabled" Value="false"/></CmdletParameters></Event>
<Event Cmdlet="Add-MailboxPermission" RunDate="2025-01-02T11:00:00Z" Succeeded="false"/>
</SearchResults>`)
	putMailFile(t, r.exchange[0], "TransportRoles/Logs/MessageTracking/MSGTRK001.LOG", "#Fields: date-time,source,event-id,sender-address,recipient-count\n2025-01-02T11:21:00.100Z,SMTP,SEND,a@example.test,50\n")
	putMailFile(t, r.postfix, "main.cf", "always_bcc = audit@example.test\nmynetworks = 0.0.0.0/0\n")
	putMailFile(t, r.postfix, "master.cf", "suspicious unix - n n - - pipe\n  flags=R user=nobody argv=/tmp/unknown\n")
	putMailFile(t, filepath.Dir(r.aliases), filepath.Base(r.aliases), "postmaster: \"|/bin/sh /tmp/unknown\"\nroot: test@external.test\n")
	for i := range 50 {
		putMailFile(t, r.spool, fmt.Sprintf("deferred/A/%05d", i), "")
	}
	var postfix, zimbra, coremail strings.Builder
	for i := range 10 {
		fmt.Fprintf(&postfix, "Jan  2 11:21:%02d mx postfix/smtpd[4942]: warning: host[192.0.2.5]: SASL PLAIN authentication failed: authentication failure\n", i)
		fmt.Fprintf(&zimbra, "2025-01-02 11:21:%02d,123 INFO [ip=127.0.0.1;oip=192.0.2.6;] security - cmd=Auth; error=authentication failed;\n", i)
		fmt.Fprintf(&coremail, "2025-01-02 11:21:%02d ip=192.0.2.7 login fail\n", i)
	}
	putMailFile(t, filepath.Dir(r.postfixLogs[0]), filepath.Base(r.postfixLogs[0]),
		postfix.String()+"Jan  2 11:22:00 mx postfix/smtpd[4942]: 08D2A9B: client=host[192.0.2.5], sasl_username=alice\n")
	putMailFile(t, r.zimbra, "jetty/webapps/service/extra.jspx", "Runtime.getRuntime().exec")
	putMailFile(t, r.zimbra, "common/conf/main.cf", "mailbox_command = /tmp/unknown")
	putMailFile(t, r.zimbra, "log/audit.log",
		zimbra.String()+"2025-01-02 11:22:00 INFO [ip=127.0.0.1;oip=192.0.2.6;] security - cmd=Auth; account=test@example.test;\n")
	putMailFile(t, r.zimbra, "log/mailbox.log", "2025-01-02 11:23:00 INFO received /service/extension/backup/mboximport\n")
	putMailFile(t, r.coremail, "conf/coremail.cf", "TrustIP=127.0.0.1; *\nAlwaysBcc=x@example.test")
	putMailFile(t, r.coremail, "var/jetty/webapps/extra.jsp", "request.getParameter processBuilder")
	putMailFile(t, r.coremail, "logs/mta_current.log", coremail.String()+"2025-01-02 11:22:00 loginip:192.0.2.7,cmd:1005,ret:0\n")
	tracker := model.NewSourceTracker()
	persistence := collectCompromise(r, tracker.Scope(model.DimPersistence, Part))
	events := collectLogs(r, 2, mailTestNow, tracker.Scope(model.DimLogAudit, PartLog))
	for _, item := range []struct {
		name, evidence string
		high           bool
	}{
		{"Exchange", "传输代理", true}, {"Exchange", "WebShell", true}, {"Postfix", "开放中继", true},
		{"Postfix", "pipe", true}, {"Postfix", "管道别名", true}, {"Postfix", "队列积压", false},
		{"Zimbra", "WebShell", true}, {"Zimbra", "投递命令", true},
		{"Coremail", "WebShell", true}, {"Coremail", "开放中继", true},
	} {
		found := false
		for _, p := range persistence {
			if strings.HasPrefix(p.Name, item.name+" ") && strings.Contains(p.Name, item.evidence) && (!item.high || p.RiskLevel == model.RiskHigh) {
				found = true
			}
		}
		if !found {
			t.Errorf("missing %s %s: %+v", item.name, item.evidence, persistence)
		}
	}
	for _, want := range []string{"Exchange ProxyLogon 可疑后端路由", "Exchange 关闭管理员审计", "Exchange 发信突增",
		"Postfix 疑似爆破后认证成功", "Zimbra 疑似爆破后认证成功", "Coremail 疑似爆破后认证成功", "Zimbra 可疑邮箱导入请求"} {
		found := false
		for _, event := range events {
			if event.Category == want {
				found = true
				if (strings.Contains(want, "爆破后") || strings.Contains(want, "审计") || strings.Contains(want, "ProxyLogon")) &&
					event.RiskLevel != model.RiskHigh {
					t.Errorf("not high risk: %+v", event)
				}
			}
			if strings.HasPrefix(event.Time, "2024") || event.Category == "Exchange 传输规则或权限变更" {
				t.Errorf("old or unsuccessful audit event included: %+v", event)
			}
		}
		if !found {
			t.Errorf("missing %q: %+v", want, events)
		}
	}
	all := collectLogs(r, 0, mailTestNow, tracker.Scope(model.DimLogAudit, PartLog))
	if len(all) != len(events)+1 {
		t.Errorf("unfiltered logs differ by %d, want 1", len(all)-len(events))
	}
}

func TestMailSourceErrorsAndMissing(t *testing.T) {
	r := mailFixtures(t)
	path := putMailFile(t, r.postfix, "main.cf", "mynetworks = 0.0.0.0/0")
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0600) })
	if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0444 != 0 {
		t.Skip("chmod does not set read permission bits on this platform")
	}
	putMailFile(t, r.exchange[0], "TransportRoles/Shared/agents.config", "<broken")
	tr := model.NewSourceTracker()
	if got := collectCompromise(r, tr.Scope(model.DimPersistence, Part)); len(got) != 0 {
		t.Errorf("unreadable file yielded findings: %+v", got)
	}
	want := map[string]model.SourceState{
		path: model.SourceNoPermission,
		filepath.Join(r.exchange[0], "TransportRoles", "Shared", "agents.config"): model.SourceUnavailable,
		r.zimbra: model.SourceNotFound, r.coremail: model.SourceNotFound,
	}
	for _, s := range tr.List() {
		if want[s.Source] == s.Status {
			delete(want, s.Source)
		}
	}
	if len(want) > 0 {
		t.Errorf("source statuses not recorded: %+v", want)
	}
	if got := collectLogs(mailRoots{}, 0, mailTestNow, tr.Scope(model.DimLogAudit, PartLog)); len(got) != 0 {
		t.Errorf("no installations but got %+v", got)
	}
}

func TestPostfixDeliveryCorrelation(t *testing.T) {
	r := mailFixtures(t)
	putMailFile(t, r.postfix, "main.cf", "")
	var log strings.Builder
	for i := range 50 {
		id := fmt.Sprintf("AF%04d", i)
		fmt.Fprintf(&log, "Jan  2 11:21:%02d mx postfix/qmgr[42]: %s: from=<a@example.test>, nrcpt=1\n", i, id)
		fmt.Fprintf(&log, "Jan  2 11:21:%02d mx postfix/smtp[46]: %s: to=<b@example.test>, status=sent (250 ok)\n", i, id)
	}
	putMailFile(t, filepath.Dir(r.postfixLogs[0]), filepath.Base(r.postfixLogs[0]), log.String())
	got := collectLogs(r, 1, mailTestNow, model.NewSourceTracker().Scope(model.DimLogAudit, PartLog))
	if len(got) != 1 || got[0].Category != "Postfix 发信突增" || !strings.Contains(got[0].Detail, "a@example.test") {
		t.Fatalf("delivery correlation: %+v", got)
	}
}

func TestPostfixOpenRelayRestrictions(t *testing.T) {
	for _, tc := range []struct {
		name, relay, recipient, networks string
		open                             bool
	}{
		{"recipient rejects", "permit", "permit_mynetworks, reject_unauth_destination", "127.0.0.0/8", false},
		{"relay defers", "permit_sasl_authenticated, defer_unauth_destination", "permit", "", false},
		{"both permit", "permit", "permit", "", true},
		{"recipient permit short-circuits", "permit", "permit, reject_unauth_destination", "", true},
		{"recipient only warns", "permit", "warn_if_reject reject_unauth_destination", "", true},
		{"relay only warns then permits", "warn_if_reject reject_unauth_destination, permit", "", "", true},
		{"recipient enforces later rejection", "permit", "warn_if_reject reject_unauth_destination, reject_unauth_destination", "", false},
		{"no explicit permit", "", "", "", false},
		{"unrestricted trusted network", "permit_mynetworks, reject_unauth_destination", "permit_mynetworks, reject_unauth_destination", "0.0.0.0/0", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			putMailFile(t, root, "main.cf", fmt.Sprintf("smtpd_relay_restrictions = %s\nsmtpd_recipient_restrictions = %s\nmynetworks = %s\n",
				tc.relay, tc.recipient, tc.networks))
			c := mailCheck{product: "Postfix"}
			c.postfixCompromise(root, "", "", "")
			open := len(c.persist) == 1 && c.persist[0].Name == "Postfix 疑似开放中继"
			if open != tc.open || !open && len(c.persist) != 0 {
				t.Errorf("want open relay finding %v, got %+v", tc.open, c.persist)
			}
		})
	}
}

func TestPostfixDateRotatedLogs(t *testing.T) {
	for _, base := range []string{"mail.log", "maillog"} {
		t.Run(base, func(t *testing.T) {
			root := t.TempDir()
			line := "Jan  2 11:21:00 mx postfix/smtpd[4942]: warning: host[192.0.2.5]: SASL PLAIN authentication failed: authentication failure\n"
			rotated := putMailFile(t, root, base+"-20250102", strings.Repeat(line, authThreshold))
			unsupported := putMailFile(t, root, base+"-20250101.xz", strings.Repeat(line, authThreshold))
			tr := model.NewSourceTracker()
			c := mailCheck{product: "Postfix", src: tr.Scope(model.DimLogAudit, PartLog)}
			c.postfixLogs([]string{filepath.Join(root, base)}, logWindow{now: mailTestNow}, nil)
			if len(c.events) != 1 || c.events[0].Channel != rotated || c.events[0].Category != "Postfix 认证失败突增" {
				t.Fatalf("rotated log findings: %+v", c.events)
			}
			for _, source := range tr.List() {
				if source.Source == unsupported && source.Status == model.SourceUnavailable {
					return
				}
			}
			t.Fatalf("unsupported rotation silently skipped: %+v", tr.List())
		})
	}
}

func TestPostfixDateRotationYear(t *testing.T) {
	root := t.TempDir()
	line := "Dec 29 11:21:00 mx postfix/smtpd[4942]: warning: host[192.0.2.5]: SASL PLAIN authentication failed: authentication failure\n"
	old := putMailFile(t, root, "maillog-20251229", strings.Repeat(line, authThreshold))
	current := putMailFile(t, root, "maillog-20261229", strings.Repeat(line, authThreshold))
	c := mailCheck{product: "Postfix"}
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	bases := []string{filepath.Join(root, "maillog")}
	c.postfixLogs(bases, logWindow{now: now, cutoff: now.AddDate(0, 0, -2)}, nil)
	if len(c.events) != 1 || c.events[0].Channel != current {
		t.Fatalf("expected only this year's archive within the cutoff: %+v", c.events)
	}
	c.events = nil
	c.postfixLogs(bases, logWindow{now: now}, nil)
	if len(c.events) != 2 || c.events[0].Channel != old || c.events[0].Time != "2025-12-29T11:21:00Z" {
		t.Fatalf("expected old archive with its original year: %+v", c.events)
	}
}

func TestZimbraArchiveWarningsInMTALog(t *testing.T) {
	r := mailFixtures(t)
	path := putMailFile(t, r.zimbra, "log/zimbra.log", "Jan  2 11:22:00 mx amavis[123]: cpio: refusing symbolic link from attachment.cpio\n"+
		"Jan  2 11:23:00 mx amavis[123]: inspected attachment.cpio\n"+
		"Dec 29 11:22:00 mx amavis[123]: cpio: refusing symbolic link from attachment.cpio\n")
	tr := model.NewSourceTracker()
	w := logWindow{now: mailTestNow, cutoff: mailTestNow.Add(-24 * time.Hour)}
	c := mailCheck{product: "Zimbra", src: tr.Scope(model.DimLogAudit, PartLog)}
	c.zimbraLogs(r.zimbra, w)
	if len(c.events) != 1 || c.events[0].Channel != path || c.events[0].Category != "Zimbra 可疑归档解包日志" {
		t.Fatalf("archive findings: %+v", c.events)
	}
}
