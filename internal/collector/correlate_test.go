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
		want                 bool
	}{
		{"matched", "root @ 203.0.113.9", "new user: name=operator, addr=203.0.113.9", 6 * time.Minute, true},
		{"same-second creation", "root @ 203.0.113.9", "new user: name=operator, addr=203.0.113.9", 5 * time.Minute, true},
		{"creation IP unavailable", "root @ 203.0.113.9", "new user: name=operator", 6 * time.Minute, true},
		{"wrong login IP", "root @ 203.0.113.10", "new user: name=operator", 6 * time.Minute, false},
		{"wrong creation IP", "root @ 203.0.113.9", "new user: name=operator, addr=203.0.113.10", 6 * time.Minute, false},
		{"wrong login account", "guest @ 203.0.113.9", "new user: name=operator", 6 * time.Minute, false},
		{"login IP unavailable", "root @ (本地/控制台)", "new user: name=operator", 6 * time.Minute, false},
		{"creation before login", "root @ 203.0.113.9", "new user: name=operator", 4*time.Minute + 30*time.Second, false},
		{"creation outside burst window", "root @ 203.0.113.9", "new user: name=operator", correlationWindow + 5*time.Minute, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			loginTime := start.Add(5 * time.Minute).Format(time.RFC3339)
			scan := &ScanResult{EventLogs: []EventLogItem{
				{Time: start.Add(tt.createOffset).Format(time.RFC3339), Channel: "auth.log", Category: "新建用户", Detail: tt.created},
				{Time: loginTime, Channel: "wtmp", Category: "登录成功会话", Detail: tt.login},
				{Channel: "auth.log", Category: "登录失败 / 爆破", loginFailures: f.bursts()},
			}}
			found := false
			for _, e := range CollectCorrelations(scan) {
				if e.Category != "研判:爆破成功并新建后门账号" {
					continue
				}
				found = true
				if e.RiskScore != 90 || !strings.Contains(e.Detail, "203.0.113.9") ||
					!strings.Contains(e.Detail, `"root"`) || !strings.Contains(e.Detail, loginTime) ||
					!strings.Contains(e.Detail, tt.created) {
					t.Fatalf("incomplete chain: %+v", e)
				}
			}
			if found != tt.want {
				t.Fatalf("chain present = %v, want %v", found, tt.want)
			}
		})
	}
}
