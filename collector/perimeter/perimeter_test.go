package perimeter

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func writeLog(t *testing.T, dir, name, body string) string {
	t.Helper()
	data := []byte(body)
	if strings.HasSuffix(name, ".gz") && name != "corrupt.gz" {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		data = buf.Bytes()
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func sourceTracker(t *testing.T) *model.SourceTracker {
	t.Helper()
	shared.ResetAbort()
	tr := model.NewSourceTracker()
	t.Cleanup(shared.BindSourceTracker(tr))
	return tr
}

func TestPerimeterFormats(t *testing.T) {
	const ts = "2026-12-30T09:00:00Z"
	pan := make([]string, 36)
	pan[3], pan[6], pan[7], pan[8], pan[30], pan[34] = "THREAT", ts, "203.0.113.2", "10.0.0.1", "alert", "critical"
	for _, tc := range []struct {
		name, body, channel, category string
	}{
		{"vpn.log", strings.Repeat("Dec 30 09:00:00 gateway openvpn[127]: 203.0.113.2:40001 TLS Auth Error: Auth Username/Password verification failed for peer user=alice\n", 15), VPN, "认证爆破"},
		{"asa.txt", strings.Repeat("<166>1 "+ts+" asa.example ASA - - - %ASA-6-113015: AAA user authentication Rejected : reason = Invalid password : user = alice : user IP = 203.0.113.2\n", 15), VPN, "认证爆破"},
		{"fortigate.log", "date=2026-12-30 time=09:00:00 tz=\"+0000\" product=FortiGate type=traffic srcip=10.0.0.1 dstip=203.0.113.3 dstport=4444 action=accept", Firewall, "出站访问可疑端口"},
		{"netfilter.log", "<4>Dec 30 09:00:00 gateway kernel: [UFW ALLOW] SRC=203.0.113.2 DST=10.0.0.1 DPT=3389", Firewall, "公网入站访问高风险管理端口"},
		{"traffic.csv", strings.Join(pan, ","), Firewall, "防火墙高危威胁告警"},
		{"threat.txt", "CEF:0|Palo Alto|Firewall|1|signature|IPS signature|9|src=203.0.113.4 dst=10.0.0.1 rt=" + ts, Firewall, "防火墙高危威胁告警"},
		{"jumpserver.csv.gz", "product,timestamp,user,asset,command\nJumpServer," + ts + ",alice,server-1,history -c\n", Bastion, "堡垒机高风险命令"},
		{"teleport.json", "{\"events\":[{\"product\":\"Teleport\",\"time\":\"" + ts + "\",\"event\":\"session.command\",\"user\":\"alice\",\"command\":\"history -c\"}]}", Bastion, "堡垒机高风险命令"},
		{"cloudflare.jsonl", "{\"Datetime\":\"" + ts + "\",\"ClientIP\":\"203.0.113.5\",\"Action\":\"log\",\"RuleID\":\"SQLi\"}\n" +
			"{\"Datetime\":\"" + ts + "\",\"ClientIP\":\"203.0.113.6\",\"Action\":\"block\",\"RuleID\":\"RCE\"}", WAF, "WAF 命中攻击但未拦截"},
		{"aws.json.gz", "{\"timestamp\":1798621200000,\"httpRequest\":{\"clientIp\":\"203.0.113.5\"},\"action\":\"ALLOW\",\"terminatingRuleId\":\"Default_Action\",\"nonTerminatingMatchingRules\":[{\"ruleId\":\"Log4j\"}]}", WAF, "WAF 命中攻击但未拦截"},
		{"modsecurity.json", "{\"product\":\"ModSecurity\",\"transaction\":{\"client_ip\":\"203.0.113.6\",\"time_stamp\":\"Wed Dec 30 09:00:00 2026\",\"messages\":[{\"message\":\"SQL Injection Attack Detected\"}]},\"action\":\"detect\"}", WAF, "WAF 命中攻击但未拦截"},
		{"aliyun.txt", "CEF:0|Aliyun|WAF|1|rule|Attack matched|8|src=203.0.113.2 act=monitor rt=" + ts, WAF, "WAF 命中攻击但未拦截"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := sourceTracker(t)
			path := writeLog(t, t.TempDir(), tc.name, tc.body)
			out := CollectPerimeter(path, 0)
			for _, e := range out {
				if e.Channel == tc.channel && e.Category == tc.category && e.RiskLevel == model.RiskHigh && len(e.RiskReasons) > 0 {
					if _, ok := shared.ParseFlexTime(e.Time); !ok {
						t.Fatalf("bad finding timestamp: %q", e.Time)
					}
					got := tr.List()
					if len(got) != 1 || got[0].Status != model.SourceRead || got[0].Count < 1 {
						t.Fatalf("expected readable source, got %+v", got)
					}
					return
				}
			}
			t.Fatalf("missing high-risk %s/%s: %+v; sources: %+v", tc.channel, tc.category, out, tr.List())
		})
	}
}

func TestPerimeterWindowRules(t *testing.T) {
	tr := sourceTracker(t)
	dir := t.TempDir()
	ts := time.Now().UTC().Add(-time.Minute)
	record := func(at time.Time, body string) string {
		return fmt.Sprintf("timestamp=%s %s\n", at.Format(time.RFC3339Nano), body)
	}
	var first, second strings.Builder
	for j := 0; j < 30; j++ {
		lines := []string{
			fmt.Sprintf("type=firewall action=deny src=203.0.113.7 dst=10.0.0.1 dpt=%d", 1000+j),
			fmt.Sprintf("type=firewall action=deny src=203.0.113.8 dst=10.0.0.%d dpt=22", 1+j),
			"type=waf action=block client_ip=203.0.113.9 attack_type=SQLi user_agent=nuclei",
		}
		if j < 5 {
			lines = append(lines, "product=GlobalProtect event=login_failed user=alice src=203.0.113.5")
		}
		if j < 10 {
			lines = append(lines, fmt.Sprintf("product=Teleport event=session.start user=bob target=server-%d", j))
		}
		w := &first
		if j > 2 {
			w = &second
		}
		for _, line := range lines {
			w.WriteString(record(ts.Add(time.Duration(j)*time.Second), line))
		}
	}
	for _, line := range []string{
		"product=GlobalProtect event=login_success user=alice src=203.0.113.5",
		"product=GlobalProtect event=login_success user=alice src=203.0.113.6",
		"type=firewall action=accept src=10.0.0.1 dst=203.0.113.10 bytes_sent=55000000",
		"type=firewall action=accept src=10.0.0.1 dst=203.0.113.11 bytes_sent=55000000",
		"product=FortiGate type=event logdesc=\"Object attribute configured\" cfgpath=firewall.policy action=Edit",
		"product=JumpServer event=session.download user=bob filesize=120000000",
		"product=Teleport event=role.update user=bob",
	} {
		second.WriteString(record(ts.Add(31*time.Second), line))
	}
	writeLog(t, dir, "z.log", first.String())
	sub := filepath.Join(dir, "child")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	writeLog(t, sub, "a.log.gz", second.String())
	writeLog(t, dir, "old.json", "{\"channel\":\"Bastion\",\"time\":\"2001-01-01T00:00:00Z\",\"user\":\"old-entry\",\"command\":\"history -c\"}")
	out := CollectPerimeter(dir, 1)
	want := map[string]model.RiskLevel{
		"认证爆破": model.RiskMedium, "爆破后登录成功": model.RiskHigh, "VPN 账号短时多来源登录": model.RiskHigh,
		"防火墙端口扫描": model.RiskHigh, "防火墙横向扫描": model.RiskHigh, "防火墙大流量出站": model.RiskHigh, "防火墙策略变更": model.RiskHigh,
		"堡垒机横向访问": model.RiskHigh, "堡垒机大批量文件传输": model.RiskHigh, "堡垒机权限或资产策略变更": model.RiskHigh,
		"WAF 高频拦截高危攻击": model.RiskMedium, "WAF 自动扫描器突发": model.RiskHigh,
	}
	for _, e := range out {
		if strings.Contains(e.Detail, "old-entry") {
			t.Fatal("record outside time window was imported")
		}
		if want[e.Category] == e.RiskLevel {
			delete(want, e.Category)
		}
	}
	if len(want) != 0 || len(tr.List()) != 3 {
		t.Fatalf("missing categories: %v; sources: %+v", want, tr.List())
	}
}

func TestPerimeterCleanAndGaps(t *testing.T) {
	tr := sourceTracker(t)
	dir := t.TempDir()
	clean := writeLog(t, dir, "clean.txt", "type=vpn event=authentication_success user=read-only srcip=198.51.100.2\n"+
		"type=firewall action=accept srcip=10.0.0.1 dstip=198.51.100.3 dstport=443 bytes_sent=1000\n"+
		"product=JumpServer event=session.command user=read-only command=\"echo ready\"\n")
	writeLog(t, dir, "clean.jsonl", "{\"action\":\"ALLOW\",\"terminatingRuleId\":\"Default_Action\",\"httpRequest\":{\"clientIp\":\"198.51.100.3\"}}\n")
	corrupt := writeLog(t, dir, "corrupt.gz", "not gzip")
	broken := writeLog(t, dir, "broken.json", "{\"events\":[")
	empty := writeLog(t, dir, "empty.log", "")
	denied := writeLog(t, dir, "denied.log", "not accessible")
	if err := os.Chmod(denied, 0); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(denied)
	permissionEnforced := os.IsPermission(err)
	if err == nil {
		f.Close()
	}
	oversize := writeLog(t, dir, "oversize.log", "")
	if err := os.Truncate(oversize, maxBytes+1); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.log")
	if out := CollectPerimeter(missing, 0); len(out) != 0 {
		t.Fatalf("missing log produced events: %+v", out)
	}
	out := CollectPerimeter(dir, 0)
	channels := map[string]bool{}
	for _, e := range out {
		channels[e.Channel] = true
		if e.RiskLevel == model.RiskHigh {
			t.Fatalf("clean log produced a High event: %+v", e)
		}
	}
	if len(channels) != 4 {
		t.Fatalf("clean data from all device types was not read: %+v", out)
	}
	want := map[string]string{
		clean: string(model.SourceRead), missing: string(model.SourceNotFound), oversize: string(model.SourceHitLimit),
		corrupt: string(model.SourceNotFound), broken: string(model.SourceNotFound), empty: string(model.SourceRead),
	}
	if permissionEnforced {
		want[denied] = string(model.SourceNoPermission)
	}
	for _, s := range tr.List() {
		if want[s.Source] == string(s.Status) && s.Part == PartPerimeter && s.Dimension == model.DimLogAudit {
			delete(want, s.Source)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing source statuses %v, got %+v", want, tr.List())
	}
}
