package scan

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"guardian/collector/perimeter"
	"guardian/model"
)

func TestPerimeterTimelineRescan(t *testing.T) {
	rescanStubs(t, 0)
	log := filepath.Join(t.TempDir(), "perimeter.log")
	now := time.Now().UTC().Format(time.RFC3339)
	lines := "timestamp=2001-01-01T00:00:00Z type=waf src=203.0.113.2 action=allow attack_type=SQLi\n" +
		"timestamp=" + now + " type=waf src=203.0.113.3 action=allow attack_type=SQLi\n"
	if err := os.WriteFile(log, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	opt := ScanOptions{TimelineDays: 1, PerimeterLogPath: log}
	r := RescanTimelineDims(opt)
	var events []model.EventLogItem
	for _, e := range r.EventLogs {
		if e.Channel == perimeter.WAF {
			events = append(events, e)
		}
	}
	if len(events) != 1 || events[0].Time != now || events[0].RiskLevel != model.RiskHigh {
		t.Fatalf("unexpected perimeter events: %+v", events)
	}
	res := model.ScanResult{Connections: []model.Connection{{RemoteAddr: "203.0.113.3"}}}
	ApplyTimelineRescan(&res, r, opt)
	if len(res.Timeline) < 2 {
		t.Fatalf("missing perimeter finding or correlation from timeline: %+v", res.Timeline)
	}
	for _, s := range res.Sources {
		if s.Source == log && s.Part == perimeter.PartPerimeter && s.Status == model.SourceRead && s.Count == 2 {
			return
		}
	}
	t.Fatalf("missing perimeter audit source: %+v", res.Sources)
}

func TestPerimeterHostCorrelation(t *testing.T) {
	const now = "2026-12-30T09:00:00Z"
	boundary := []model.EventLogItem{
		{Channel: perimeter.VPN, Time: now, Detail: "src=203.0.113.2 dst=- user=\"alice\""},
		{Channel: perimeter.Bastion, Time: now, Detail: "src=203.0.113.3 dst=- user=\"bob\""},
		{Channel: perimeter.Firewall, Time: now, Detail: "src=10.0.0.1 dst=203.0.113.4 user=\"\""},
		{Channel: perimeter.WAF, Time: now, Detail: "src=2001:db8::9 dst=- user=\"\""},
	}
	host := []model.EventLogItem{
		{Channel: "auth.log", Category: "SSH 登录成功", Detail: "Accepted password for alice from 203.0.113.2 port 22"},
		{Channel: "journald", Category: "sudo 提权命令", Detail: "sudo[123]: bob : TTY=pts/1"},
		{Channel: "Security", EventID: 4624, Category: "RDP 远程登录", Detail: "登录账号=bob；来源IP=203.0.113.2；Windows event"},
	}
	for _, tc := range []struct {
		name string
		in   model.ScanResult
		ip   int
		user int
	}{
		{"matches all host sources", model.ScanResult{EventLogs: append(append([]model.EventLogItem{}, boundary...), host...),
			WebLogs: []model.WebLogItem{{ClientIP: "203.0.113.3"}}, Connections: []model.Connection{{RemoteAddr: "203.0.113.4"}, {RemoteAddr: "2001:db8::9"}}}, 4, 2},
		{"no perimeter data", model.ScanResult{EventLogs: host, WebLogs: []model.WebLogItem{{ClientIP: "203.0.113.2"}}}, 0, 0},
		{"no overlap", model.ScanResult{EventLogs: append(append([]model.EventLogItem{}, boundary...),
			model.EventLogItem{Channel: "auth.log", Category: "SSH 登录成功", Detail: "Accepted password for malice from 203.0.113.20 port 22"},
			model.EventLogItem{Channel: "AWS CloudTrail", Category: "CreateUser", Detail: "actor=alice ip=203.0.113.2"}),
			Connections: []model.Connection{{RemoteAddr: "10.0.0.1"}}}, 0, 0},
		{"windows and account creation", model.ScanResult{EventLogs: append(append([]model.EventLogItem{}, boundary...),
			model.EventLogItem{Channel: "Security", EventID: 4624, Category: "RDP 远程登录", Detail: "登录账号=bob；来源IP=；"},
			model.EventLogItem{Channel: "auditd", Category: "新建用户", Detail: "op=adding-user acct=\"alice\" addr=?"},
		)}, 0, 2},
		{"windows local group addition", model.ScanResult{EventLogs: append(append([]model.EventLogItem{}, boundary...),
			model.EventLogItem{Channel: "Security", EventID: 4732, Category: "加入本地组", Detail: "账户 alice 加入本地组 Administrators（操作者 bob，4732）"},
		)}, 0, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ip, user := 0, 0
			for _, e := range CollectCorrelations(&tc.in) {
				switch e.Category {
				case "边界入口与主机活动关联":
					ip++
				case "边界账号与主机行为关联":
					user++
				default:
					continue
				}
				if e.Channel != "correlation" || e.Time != now || e.RiskLevel != model.RiskHigh {
					t.Fatalf("bad correlation: %+v", e)
				}
			}
			if ip != tc.ip || user != tc.user {
				t.Fatalf("got %d IP and %d user matches, want %d and %d", ip, user, tc.ip, tc.user)
			}
		})
	}
}

func TestPerimeterWindowsGroupAccountNames(t *testing.T) {
	for _, tc := range []struct {
		perimeterUser, groupMember string
		want                       int
	}{
		{"alice", "CN=alice,CN=Users,DC=corp,DC=local", 1},
		{"alice", `CORP\alice`, 1},
		{"alice@corp.local", `CORP\alice`, 1},
		{`CORP\alice`, "alice@corp.local", 1},
		{`CORP\alice`, `OTHER\alice`, 0},
		{"alice@corp.local", "CN=alice,DC=other,DC=local", 0},
		{"alice@corp.local", "CN=alice,DC=corp,DC=example", 0},
		{"alice@corp.local", "CN=alice,DC=CORP,DC=local", 1},
		{`CORP\alice`, "alice", 1},
		{"alice", "CN=malice,CN=Users,DC=corp,DC=local", 0},
		{"alice", "CN=,CN=Users,DC=corp,DC=local", 0},
		{"", `CORP\alice`, 0},
	} {
		t.Run(tc.perimeterUser+"/"+tc.groupMember, func(t *testing.T) {
			r := model.ScanResult{EventLogs: []model.EventLogItem{
				{Channel: perimeter.VPN, Detail: "src=- dst=- user=" + strconv.Quote(tc.perimeterUser)},
				{Channel: "Security", EventID: 4732, Category: "加入本地组", Detail: "账户 " + tc.groupMember + " 加入本地组 Administrators（操作者 bob，4732）"},
			}}
			var got int
			for _, e := range CollectCorrelations(&r) {
				if e.Category == "边界账号与主机行为关联" {
					got++
				}
			}
			if got != tc.want {
				t.Fatalf("got %d account correlations, want %d", got, tc.want)
			}
		})
	}
}

func TestPerimeterWindowsGroupAccountMultipleDomains(t *testing.T) {
	r := model.ScanResult{EventLogs: []model.EventLogItem{
		{Channel: perimeter.VPN, Time: "2026-01-02T15:04:05Z", Detail: `src=- dst=- user="CORP\\alice"`},
		{Channel: perimeter.VPN, Time: "2026-01-03T15:04:05Z", Detail: `src=- dst=- user="OTHER\\alice"`},
		{Channel: "Security", EventID: 4732, Category: "加入本地组", Detail: `账户 CORP\alice 加入本地组 Administrators（操作者 bob，4732）`},
	}}
	var times []string
	for _, e := range CollectCorrelations(&r) {
		if e.Category == "边界账号与主机行为关联" {
			times = append(times, e.Time)
		}
	}
	if len(times) != 1 || times[0] != r.EventLogs[0].Time {
		t.Fatalf("correlation times %v, want only %s", times, r.EventLogs[0].Time)
	}
}

func TestPerimeterAccountCandidatePriority(t *testing.T) {
	const first = "2026-01-02T15:04:05Z"
	const second = "2026-01-03T15:04:05Z"
	for _, tc := range []struct {
		name           string
		perimeterUsers [2]string
		hostUsers      []string
		want           string
	}{
		{"bare host remains ambiguous after exact match", [2]string{`CORP\alice`, `OTHER\alice`}, []string{`CORP\alice`, "alice", `CORP\alice`}, first},
		{"compatible domain precedes bare candidate", [2]string{"alice", `CORP\alice`}, []string{"alice@corp.local", "alice@corp.local"}, second},
		{"exact domain precedes compatible candidate", [2]string{`CORP\alice`, "alice@corp.local"}, []string{"alice@corp.local"}, second},
		{"bare fallback with no compatible candidate", [2]string{"alice", `OTHER\alice`}, []string{"alice@corp.local"}, first},
		{"ambiguous compatible candidates", [2]string{"alice@corp.local", "alice@corp.example"}, []string{`CORP\alice`}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := model.ScanResult{EventLogs: []model.EventLogItem{
				{Channel: perimeter.VPN, Time: first, Detail: "src=- dst=- user=" + strconv.Quote(tc.perimeterUsers[0])},
				{Channel: perimeter.VPN, Time: second, Detail: "src=- dst=- user=" + strconv.Quote(tc.perimeterUsers[1])},
			}}
			for _, user := range tc.hostUsers {
				r.EventLogs = append(r.EventLogs, model.EventLogItem{
					Channel: "Security", EventID: 4732, Category: "加入本地组", Detail: "账户 " + user + " 加入本地组 Administrators（操作者 bob，4732）",
				})
			}
			var times []string
			for _, e := range CollectCorrelations(&r) {
				if e.Category == "边界账号与主机行为关联" {
					times = append(times, e.Time)
				}
			}
			if tc.want == "" && len(times) != 0 || tc.want != "" && (len(times) != 1 || times[0] != tc.want) {
				t.Fatalf("correlation times %v, want only %q", times, tc.want)
			}
		})
	}
}
