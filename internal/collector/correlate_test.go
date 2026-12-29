package collector

import (
	"strings"
	"testing"
	"time"
)

func TestLoginCorrelations(t *testing.T) {
	for _, tt := range []struct {
		name, failed, success, created, at string
		wantLogin, wantAccount             bool
	}{
		{"matching", "203.0.113.9 root 1200 次", "root @ 203.0.113.9 (pts/2)", "new user: name=root, addr=203.0.113.9", "2026-08-21 03:11:00", true, true},
		{"different IP", "203.0.113.9 root 1200 次", "root @ 203.0.113.10 (pts/2)", "new user: name=root, addr=203.0.113.10", "2026-08-21 03:11:00", false, false},
		{"different account", "203.0.113.9 root 1200 次", "operator @ 203.0.113.9 (pts/2)", "new user: name=operator, addr=203.0.113.9", "2026-08-21 03:11:00", false, true},
		{"no IP", "acct=root", "root @ (本地/控制台)", "new user: name=root", "2026-08-21 03:11:00", true, true},
		{"different new account without IP", "203.0.113.9 root 1200 次", "root @ 203.0.113.9 (pts/2)", "new user: name=operator", "2026-08-21 03:11:00", true, true},
		{"out of window", "203.0.113.9 root 1200 次", "root @ 203.0.113.9 (pts/2)", "new user: name=root", "2026-08-22 03:11:01", false, false},
		{"before brute force", "203.0.113.9 root 1200 次", "root @ 203.0.113.9 (pts/2)", "new user: name=root", "2026-08-20 03:10:59", false, false},
		{"missing time", "203.0.113.9 root 1200 次", "root @ 203.0.113.9 (pts/2)", "new user: name=root", "", false, false},
		{"unknown creation actor", "203.0.113.9 root 1200 次", "root @ 203.0.113.9 (pts/2)", "new user", "2026-08-21 03:11:00", true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := &ScanResult{EventLogs: []EventLogItem{
				{Time: "2026-08-20 03:11:00", Channel: "btmp", Category: "失败登录来源(爆破)", Detail: tt.failed},
				{Time: tt.at, Channel: "wtmp", Category: "登录成功会话", Detail: tt.success},
				{Time: tt.at, Channel: "auth.log", Category: "新建用户", Detail: tt.created},
			}}
			found := map[string]bool{}
			for _, e := range CollectCorrelations(r) {
				found[e.Category] = true
			}
			if found["研判:疑似爆破成功入侵"] != tt.wantLogin || found["研判:疑似后门账号"] != tt.wantAccount {
				t.Fatalf("unexpected categories: %v", found)
			}
		})
	}
	if got := CollectCorrelations(nil); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestAuthFailureBurstNotMixedAcrossAccountsOrDates(t *testing.T) {
	id := eventLoginIdentity("host sshd: Failed password for invalid user root from 203.0.113.9 port 22")
	other := eventLoginIdentity("host sshd: Failed password for guest from 203.0.113.9 port 22")
	at := time.Date(2026, 8, 20, 3, 0, 0, 0, time.Local)
	f := failureTimes{}
	for i := 0; i < minBruteFailures-1; i++ {
		f.add(id, at.Add(time.Duration(i)*time.Minute))
	}
	f.add(other, at)
	f.add(id, at.Add(-3*correlationWindow))
	if got := f.bursts(); len(got) != 0 {
		t.Fatal(got)
	}
	f.add(id, at.Add(4*time.Minute))
	r := &ScanResult{EventLogs: []EventLogItem{
		{Time: fmtTime(at), Channel: "auth.log", Category: "登录失败 / 爆破", loginFailures: f.bursts()},
		{Time: fmtTime(at.Add(5 * time.Minute)), Channel: "wtmp", Category: "登录成功会话", Detail: "root @ 203.0.113.9 (pts/2)"},
	}}
	if got := CollectCorrelations(r); len(got) != 1 || got[0].Category != "研判:疑似爆破成功入侵" {
		t.Fatal(got)
	}
}

func TestCorrelationsRequireQualifiedFailureBurst(t *testing.T) {
	id := eventLoginIdentity("Failed password for root from 203.0.113.9 port 22")
	start := time.Date(2026, 8, 20, 3, 0, 0, 0, time.UTC)
	f := failureTimes{}
	for i := 0; i <= minBruteFailures; i++ {
		f.add(id, start.Add(time.Duration(i)*time.Minute))
	}
	qualified := start.Add(time.Duration(minBruteFailures-1) * time.Minute)
	for _, tt := range []struct {
		name string
		at   time.Time
		want int
	}{
		{"before fifth failure", qualified.Add(-time.Second), 0},
		{"at fifth failure", qualified, 3},
		{"after fifth failure", qualified.Add(time.Second), 3},
		{"past last failure window", qualified.Add(time.Minute + correlationWindow + time.Second), 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			at := tt.at.Format(time.RFC3339)
			r := &ScanResult{EventLogs: []EventLogItem{
				{Channel: "auth.log", Category: "登录失败 / 爆破", loginFailures: f.bursts()},
				{Time: at, Channel: "wtmp", Category: "登录成功会话", Detail: "root @ 203.0.113.9 (pts/2)"},
				{Time: at, Channel: "auth.log", Category: "新建用户", Detail: "new user: name=operator"},
			}}
			if got := CollectCorrelations(r); len(got) != tt.want {
				t.Fatalf("got %v, want %d correlations", got, tt.want)
			}
		})
	}
}

func TestBruteForceLoginCreationChain(t *testing.T) {
	start := time.Date(2026, 8, 20, 3, 0, 0, 0, time.UTC)
	f := failureTimes{}
	id := eventLoginIdentity("Failed password for root from 203.0.113.9 port 22")
	for i := 0; i < minBruteFailures; i++ {
		f.add(id, start.Add(time.Duration(i)*time.Minute))
	}
	for _, tt := range []struct {
		name, login, created string
		createOffset         time.Duration
		score                int
		attribution          string
	}{
		{"matched", "root @ 203.0.113.9", "new user: name=operator, addr=203.0.113.9, Actor=root", 6 * time.Minute, 90, "均匹配"},
		{"same-second creation", "root @ 203.0.113.9", "new user: name=operator, addr=203.0.113.9, by=root", 5 * time.Minute, 90, "均匹配"},
		{"audit UID", "root @ 203.0.113.9", "new user: name=operator, auid=0, addr=203.0.113.9", 6 * time.Minute, 90, "均匹配"},
		{"sudo invoker", "root @ 203.0.113.9", "sudo[42]: root : USER=operator ; new user: name=operator, addr=203.0.113.9", 6 * time.Minute, 90, "均匹配"},
		{"creation IP unavailable", "root @ 203.0.113.9", "new user: name=operator, creator=root", 6 * time.Minute, 75, "来源 IP 未确认"},
		{"creator unavailable", "root @ 203.0.113.9", "new user: name=operator, addr=203.0.113.9", 6 * time.Minute, 75, "操作账号未确认"},
		{"attribution unavailable", "root @ 203.0.113.9", "new user: name=root, auid=4294967295", 6 * time.Minute, 75, "仅时间窗关联"},
		{"wrong creator", "root @ 203.0.113.9", "new user: name=root, addr=203.0.113.9, actor=guest", 6 * time.Minute, 0, ""},
		{"wrong creator UID", "root @ 203.0.113.9", "new user: name=root, addr=203.0.113.9, auid=1000", 6 * time.Minute, 0, ""},
		{"wrong login IP", "root @ 203.0.113.10", "new user: name=operator", 6 * time.Minute, 0, ""},
		{"wrong creation IP", "root @ 203.0.113.9", "new user: name=operator, addr=203.0.113.10", 6 * time.Minute, 0, ""},
		{"wrong login account", "guest @ 203.0.113.9", "new user: name=operator", 6 * time.Minute, 0, ""},
		{"login IP unavailable", "root @ (本地/控制台)", "new user: name=operator", 6 * time.Minute, 0, ""},
		{"creation before login", "root @ 203.0.113.9", "new user: name=operator", 4*time.Minute + 30*time.Second, 0, ""},
		{"creation outside burst window", "root @ 203.0.113.9", "new user: name=operator", correlationWindow + 5*time.Minute, 0, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			loginTime := start.Add(5 * time.Minute).Format(time.RFC3339)
			scan := &ScanResult{EventLogs: []EventLogItem{
				{Time: start.Add(tt.createOffset).Format(time.RFC3339), Channel: "auth.log", Category: "新建用户", Detail: tt.created},
				{Time: loginTime, Channel: "wtmp", Category: "登录成功会话", Detail: tt.login},
				{Channel: "auth.log", Category: "登录失败 / 爆破", loginFailures: f.bursts()},
			}, Accounts: []AccountItem{{Username: "root", UID: 0}}}
			score, pair := 0, false
			for _, e := range CollectCorrelations(scan) {
				if e.Category == "研判:疑似后门账号" {
					pair = strings.Contains(e.Detail, tt.attribution)
				}
				if e.Category != "研判:爆破成功并新建后门账号" && e.Category != "研判:爆破成功后新建用户(来源未确认)" {
					continue
				}
				score = e.RiskScore
				if (score == 90) != (e.Category == "研判:爆破成功并新建后门账号") ||
					!strings.Contains(e.Detail, tt.attribution) || !strings.Contains(e.Detail, "203.0.113.9") ||
					!strings.Contains(e.Detail, `"root"`) || !strings.Contains(e.Detail, loginTime) ||
					!strings.Contains(e.Detail, tt.created) {
					t.Fatalf("incomplete chain: %+v", e)
				}
			}
			if score != tt.score || (tt.score != 0 && !pair) {
				t.Fatalf("chain score = %d, want %d; two-event attribution label present = %t", score, tt.score, pair)
			}
		})
	}
}

func TestCorrelationsDeduplicateAuditAndTextCreations(t *testing.T) {
	const auditAt = "2026-08-21T03:12:00Z"
	for _, tt := range []struct {
		name, channel, textAt, text, audit string
		pairCount, chainScore              int
	}{
		{"matching audit attribution", "auth.log", "2026-08-21T03:11:55Z", "name=operator", `acct="operator" addr=203.0.113.9 auid=0`, 1, 90},
		{"audit actor conflict", "journald", "2026-08-21T03:12:05Z", "name=operator", `acct="operator" addr=203.0.113.9 auid=1000`, 0, 0},
		{"audit IP conflict", "syslog", auditAt, "name=operator, addr=203.0.113.9, actor=root", `acct="operator" addr=203.0.113.10 auid=0`, 0, 0},
		{"missing audit IP supplied by text", "auth.log", auditAt, "name=operator, addr=203.0.113.9", `acct="operator" auid=0`, 1, 90},
		{"same account outside window", "auth.log", "2026-08-21T03:12:06Z", "name=operator", `acct="operator" addr=203.0.113.10 auid=0`, 1, 75},
		{"different accounts", "auth.log", auditAt, "name=another", `acct="operator" addr=203.0.113.10 auid=0`, 1, 75},
		{"no audit account", "auth.log", auditAt, "name=operator", "addr=203.0.113.10 auid=0", 1, 75},
		{"no audit event", "auth.log", auditAt, "name=operator", "", 1, 75},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := &ScanResult{
				EventLogs: []EventLogItem{
					{Time: "2026-08-21T03:10:00Z", Channel: "btmp", Category: "失败登录来源(爆破)", Detail: "203.0.113.9 root 10 次"},
					{Time: "2026-08-21T03:11:00Z", Channel: "wtmp", Category: "登录成功会话", Detail: "root @ 203.0.113.9"},
					{Time: tt.textAt, Channel: tt.channel, Category: "新建用户", Detail: "host useradd[42]: new user: " + tt.text},
				},
				Accounts: []AccountItem{{Username: "root", UID: 0}},
			}
			if tt.audit != "" {
				r.EventLogs = append(r.EventLogs, EventLogItem{
					Time: auditAt, Channel: "auditd", Category: "新建用户", Detail: "audit(1787281920.000:44) " + tt.audit,
				})
			}
			for i := 0; i < 2; i++ {
				got := CollectCorrelations(r)
				pairCount, chainScore := 0, 0
				for _, e := range got {
					switch e.Category {
					case "研判:疑似后门账号":
						pairCount = strings.Count(e.Detail, "; [") + 1
					case "研判:爆破成功并新建后门账号", "研判:爆破成功后新建用户(来源未确认)":
						chainScore = e.RiskScore
					}
				}
				if pairCount != tt.pairCount || chainScore != tt.chainScore {
					t.Fatalf("pair count = %d, chain score = %d; want %d, %d; got %+v", pairCount, chainScore, tt.pairCount, tt.chainScore, got)
				}
				if tt.audit != "" {
					r.EventLogs[2], r.EventLogs[3] = r.EventLogs[3], r.EventLogs[2]
				}
			}
		})
	}
}

func TestCreationChainPreservesFractionalTimestamps(t *testing.T) {
	const second = "2026-08-21T03:12:00"
	for _, tt := range []struct {
		name, audit, syslog, want string
	}{
		{"fractional audit", second + ".750Z", second + "Z", second + ".75Z"},
		{"fractional syslog", second + "Z", second + ".750Z", second + ".75Z"},
		{"untimed syslog", second + ".750Z", "", second + ".75Z"},
		{"both whole-second", second + "Z", second + "Z", ""},
		{"earlier audit beats later syslog", second + ".250Z", second + ".750Z", ""},
		{"earlier syslog timestamp", second + "Z", second + ".250Z", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const loginAt = second + ".5Z"
			r := &ScanResult{
				EventLogs: []EventLogItem{
					{Time: "2026-08-21T03:10:00Z", Channel: "btmp", Category: "失败登录来源(爆破)", Detail: "203.0.113.9 root 10 次"},
					{Time: loginAt, Channel: "journald", Category: "SSH 登录成功", Detail: "Accepted publickey for root from 203.0.113.9 port 22"},
					{Time: tt.audit, Channel: "auditd", Category: "新建用户", Detail: `acct="operator" addr=203.0.113.9 auid=0`},
					{Time: tt.syslog, Channel: "auth.log", Category: "新建用户", Detail: "host useradd[42]: new user: name=operator"},
				},
				Accounts: []AccountItem{{Username: "root", UID: 0}},
			}
			for _, e := range CollectCorrelations(r) {
				switch e.Category {
				case "研判:爆破成功后新建用户(来源未确认)":
					t.Fatalf("unexpected unconfirmed chain: %+v", e)
				case "研判:爆破成功并新建后门账号":
					if tt.want == "" || e.RiskScore != 90 || !strings.Contains(e.Detail, loginAt) ||
						!strings.Contains(e.Detail, ": "+tt.want+" acct=") {
						t.Fatalf("unexpected confirmed chain: %+v", e)
					}
					return
				}
			}
			if tt.want != "" {
				t.Fatal("missing confirmed creation chain")
			}
		})
	}
}
