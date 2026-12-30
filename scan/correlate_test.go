package scan

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"guardian/collector/host"
	"guardian/collector/shared"
	"guardian/model"
)

func TestCollectCorrelationsLinux(t *testing.T) {
	r := &model.ScanResult{
		Host: model.HostInfo{OS: "linux"},
		EventLogs: []model.EventLogItem{
			{Channel: "btmp", Time: "2026-01-01 09:00:00", Detail: "203.0.113.1 user"},
			{Channel: "wtmp", Time: "2026-01-01 09:05:00", Category: "登录成功会话", Detail: "203.0.113.1 user", RiskReasons: []string{"公网地址"}},
			{Channel: "auditd", Time: "2026-01-01 09:06:00", Category: "新建用户", Detail: "addr=203.0.113.1"},
		},
		Persistence: []model.PersistenceItem{{Category: "反弹shell"}, {Category: "无文件进程(deleted)"}},
	}
	var got []string
	for _, e := range CollectCorrelations(r) {
		got = append(got, e.Category)
	}
	want := []string{"研判:疑似爆破成功入侵", "研判:疑似后门账号", "研判:爆破成功后新建用户(来源未确认)", "研判:活动反弹shell", "研判:无文件驻留进程"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestCollectCorrelationsWindows(t *testing.T) {
	failure := model.EventLogItem{Channel: "Security", EventID: 4625, Time: "2026-01-01 09:00:00",
		Detail: "登录账号=User；来源IP=203.0.113.4；failed", RiskScore: 50}
	success := model.EventLogItem{Channel: "Security", EventID: 4624, Time: "2026-01-01 09:02:00",
		Detail: "登录账号=user；来源IP=203.0.113.4；success"}
	rules := []struct {
		category string
		result   model.ScanResult
		level    model.RiskLevel
	}{
		{"Windows 疑似爆破成功入侵", model.ScanResult{EventLogs: []model.EventLogItem{failure, success}}, model.RiskHigh},
		{"Windows 疑似爆破后建立后门账号", model.ScanResult{EventLogs: []model.EventLogItem{failure,
			{Channel: "Security", EventID: 4732, Time: "2026-01-01 09:10:00", Category: "加入本地组",
				Detail: "账户 user 加入本地组 Administrators — 特权组提权(T1098)", RiskScore: 70, RiskLevel: model.RiskHigh}}}, model.RiskHigh},
		{"Windows 疑似爆破后建立后门账号", model.ScanResult{EventLogs: []model.EventLogItem{failure,
			{Channel: "Security", EventID: 4732, Time: "2026-01-01 09:10:00", Category: "加入本地组",
				Detail: "账户 user 加入本地组 Backup Operators — 特权组提权(T1098)", RiskScore: 70, RiskLevel: model.RiskHigh}}}, model.RiskHigh},
		{"Windows 清日志掩盖入侵痕迹", model.ScanResult{EventLogs: []model.EventLogItem{{Channel: "System", EventID: 104}},
			Persistence: []model.PersistenceItem{{Name: "startup", RiskLevel: model.RiskMedium}}}, model.RiskHigh},
		{"Windows 内存注入/C2通道与网络活动关联", model.ScanResult{
			Processes:   []model.ProcessInfo{{PID: 22, RiskLevel: model.RiskHigh, RiskReasons: []string{"模块踩踏: foo.dll"}}},
			Connections: []model.Connection{{PID: 22, RemoteAddr: "203.0.113.9", RiskLevel: model.RiskMedium}}}, model.RiskHigh},
		{"Windows 内存注入/C2通道与网络活动关联", model.ScanResult{
			Persistence: []model.PersistenceItem{{Category: host.WinPipeCategory, Name: "msagent_example", RiskLevel: model.RiskHigh}},
			NetRecon:    []model.NetReconItem{{Kind: "SMB", Value: "203.0.113.9", RiskLevel: model.RiskMedium}}}, model.RiskMedium},
		{"Windows 落地执行与持久化/反取证关联", model.ScanResult{
			ExecArtifacts: []model.ExecArtifactItem{{Source: "$MFT", Name: "example.exe", Detail: `C:\Temp\example.exe；NTFS timestamps`, RiskLevel: model.RiskLow}},
			Processes:     []model.ProcessInfo{{Name: "example.exe", Exe: `C:\Temp\example.exe`, RiskLevel: model.RiskMedium}}}, model.RiskHigh},
	}
	for _, rule := range rules {
		rule.result.Host.OS = "windows"
		got := CollectCorrelations(&rule.result)
		if len(got) != 1 || got[0].Category != rule.category || got[0].RiskLevel != rule.level || got[0].Channel != "correlation" ||
			got[0].Detail == "" || len(got[0].RiskReasons) != 1 {
			t.Fatalf("%s: got %+v", rule.category, got)
		}
	}
	mismatch := success
	mismatch.Detail = "登录账号=other；来源IP=203.0.113.5；success"
	reversed := success
	reversed.Time = "2026-01-01 08:30:00"
	for _, r := range []*model.ScanResult{
		nil, {},
		{EventLogs: []model.EventLogItem{failure, mismatch}},
		{EventLogs: []model.EventLogItem{failure, reversed}},
		{EventLogs: []model.EventLogItem{failure,
			{Channel: "Security", EventID: 4732, Time: "2026-01-01 09:10:00", Category: "加入本地组",
				Detail: "账户 user 加入本地组 Users", RiskScore: 35, RiskLevel: model.RiskMedium}}},
		{Host: model.HostInfo{OS: "linux"}, EventLogs: []model.EventLogItem{failure, success}},
		{Host: model.HostInfo{OS: "windows"}, EventLogs: []model.EventLogItem{{Channel: "System", EventID: 104, Category: "应用日志被清除"}},
			Persistence: []model.PersistenceItem{{RiskLevel: model.RiskHigh}}},
		{Host: model.HostInfo{OS: "windows"}, Processes: []model.ProcessInfo{{PID: 10, RiskLevel: model.RiskHigh, RiskReasons: []string{"反射注入"}}},
			Connections: []model.Connection{{PID: 11, RiskLevel: model.RiskHigh, RemoteAddr: "203.0.113.1"}}},
		{Host: model.HostInfo{OS: "windows"}, Processes: []model.ProcessInfo{{PID: 10, RiskLevel: model.RiskMedium, RiskReasons: []string{
			"进程路径可疑", "反射注入", "（本机共 20 个进程存在相同内存特征，疑似安全软件/输入法/加速器等向全局注入而非定向攻击，已降级为关注）",
		}}}, Connections: []model.Connection{{PID: 10, RiskLevel: model.RiskHigh, RemoteAddr: "203.0.113.1"}}},
	} {
		if got := CollectCorrelations(r); len(got) != 0 {
			t.Fatalf("unexpected correlation: %+v", got)
		}
	}
}

func TestCollectCorrelationsWindowsSingleFailedLogon(t *testing.T) {
	r := model.ScanResult{Host: model.HostInfo{OS: "windows"}, EventLogs: []model.EventLogItem{
		{Channel: "Security", EventID: 4625, Time: "2026-01-01 09:00:00", Category: "爆破来源 IP",
			Detail: "来源IP=203.0.113.4；来源 203.0.113.4 共 1 次登录失败", RiskScore: 30, RiskLevel: model.RiskMedium},
		{Channel: "Security", EventID: 4624, Time: "2026-01-01 09:02:00",
			Detail: "登录账号=user；来源IP=203.0.113.4；success"},
		{Channel: "Security", EventID: 4720, Time: "2026-01-01 09:05:00"},
	}}
	if got := CollectCorrelations(&r); len(got) != 0 {
		t.Fatalf("one failed login must not be treated as brute force: %+v", got)
	}
}

func TestCollectCorrelationsWindowsSpacedExecutableName(t *testing.T) {
	const path = `C:\ProgramData\MY TOOL.exe`
	for _, tc := range []struct {
		name   string
		result model.ScanResult
		want   model.RiskLevel
	}{
		{"process path", model.ScanResult{Processes: []model.ProcessInfo{{Exe: path, RiskLevel: model.RiskMedium}}}, model.RiskHigh},
		{"persistence command", model.ScanResult{Persistence: []model.PersistenceItem{{Command: `"` + path + `" --run`, RiskLevel: model.RiskMedium}}}, model.RiskHigh},
		{"different path", model.ScanResult{Processes: []model.ProcessInfo{{Exe: `C:\Downloads\my tool.exe`, RiskLevel: model.RiskMedium}}}, model.RiskMedium},
		{"partial name", model.ScanResult{Processes: []model.ProcessInfo{{Exe: path + ".bak", RiskLevel: model.RiskMedium}}}, model.RiskMedium},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.result.Host.OS = "windows"
			tc.result.ExecArtifacts = []model.ExecArtifactItem{{Source: "$MFT", Name: path, RiskLevel: model.RiskLow}}
			if got := CollectCorrelations(&tc.result); len(got) != 1 || got[0].RiskLevel != tc.want ||
				got[0].Category != "Windows 落地执行与持久化/反取证关联" {
				t.Fatalf("want %s execution correlation, got %+v", tc.want, got)
			}
		})
	}
}

func TestWindowsExecutionBasenameOnly(t *testing.T) {
	r := model.ScanResult{Host: model.HostInfo{OS: "windows"},
		ExecArtifacts: []model.ExecArtifactItem{{Source: "USN日志", Name: "setup.exe", Detail: "NTFS USN: Reason=0x00001000", RiskLevel: model.RiskLow}},
		Persistence:   []model.PersistenceItem{{Command: `"C:\Program Files\Product\setup.exe" --configure`, RiskLevel: model.RiskMedium}},
	}
	if got := CollectCorrelations(&r); len(got) != 1 || got[0].RiskLevel != model.RiskMedium {
		t.Fatalf("basename alone is not sufficient for High: %+v", got)
	}
}

func TestCollectCorrelationsWindowsKeepsInWindowLogon(t *testing.T) {
	failure := model.EventLogItem{Channel: "Security", EventID: 4625, Time: "2026-01-01 09:00:00", RiskScore: 50,
		Detail: "来源IP=203.0.113.4；来源 203.0.113.4 共 5 次登录失败"}
	for _, category := range []string{"网络登录成功", "RDP 远程登录"} {
		earlier := model.EventLogItem{Channel: "Security", EventID: 4624, Time: "2026-01-01 09:05:00",
			Category: category, Detail: "登录账号=user；来源IP=203.0.113.4；success"}
		later := earlier
		later.Time = "2026-01-01 10:00:00"
		events := []model.EventLogItem{failure}
		if category == "RDP 远程登录" {
			events = append(events, later)
		}
		got := shared.RelatedWindowsLogons(events, []model.EventLogItem{later, earlier})
		if len(got) != 1 || got[0].Time != earlier.Time {
			t.Fatalf("%s: expected in-window login, got %+v", category, got)
		}
		r := model.ScanResult{Host: model.HostInfo{OS: "windows"}, EventLogs: append(events, got...)}
		if alerts := CollectCorrelations(&r); len(alerts) != 1 || alerts[0].RiskLevel != model.RiskHigh {
			t.Fatalf("%s: expected a high-confidence correlation, got %+v", category, alerts)
		}
		if duplicates := shared.RelatedWindowsLogons(r.EventLogs, []model.EventLogItem{earlier}); len(duplicates) != 0 {
			t.Fatalf("%s: duplicated an already-reported login: %+v", category, duplicates)
		}
	}
}
func TestWindowsLogonMatchesBurstBeforeSuccessDespiteLaterFailure(t *testing.T) {
	failure := model.EventLogItem{
		Channel: "Security", EventID: 4625, RiskScore: 50,
		Time: "2026-01-01 09:07:00", Detail: "登录账号=user",
	}
	for _, stamp := range []string{"08:55:00", "08:56:00", "08:57:00", "08:58:00", "08:59:00", "09:07:00"} {
		failure.WinFailures = append(failure.WinFailures, shared.WinLogonTime("2026-01-01 "+stamp))
	}
	success := model.EventLogItem{Channel: "Security", EventID: 4624, Time: "2026-01-01 09:00:00", Detail: "登录账号=user"}
	if first, _, score := shared.WindowsLogonPair([]model.EventLogItem{failure}, []model.EventLogItem{success}); score != 80 || first.Time != "2026-01-01 08:59:00" {
		t.Fatalf("want the preceding burst at 08:59 with score 80, got %s / %d", first.Time, score)
	}
	for _, stamp := range []string{"08:58:00", "09:30:00"} {
		success.Time = "2026-01-01 " + stamp
		if _, _, score := shared.WindowsLogonPair([]model.EventLogItem{failure}, []model.EventLogItem{success}); score != 0 {
			t.Fatalf("unexpected score %d without five failures in the window before %s", score, stamp)
		}
	}
}

func TestLoginCorrelations(t *testing.T) {
	for _, tt := range []struct {
		name, failed, success, created, at string
		wantLogin, wantAccount             bool
	}{
		{"matching", "203.0.113.9 root 1200 次", "root @ 203.0.113.9 (pts/2)", "new user: name=root, addr=203.0.113.9", "2026-08-21 03:11:00", true, true},
		{"different IP", "203.0.113.9 root 1200 次", "root @ 203.0.113.10 (pts/2)", "new user: name=root, addr=203.0.113.10", "2026-08-21 03:11:00", false, false},
		{"different account", "203.0.113.9 root 1200 次", "operator @ 203.0.113.9 (pts/2)", "new user: name=operator, addr=203.0.113.9", "2026-08-21 03:11:00", false, true},
		{"no IP", "acct=root", "root @ (本地/控制台)", "new user: name=root", "2026-08-21 03:11:00", false, false},
		{"failure IP missing", "acct=root", "root @ 203.0.113.9 (pts/2)", "new user: name=root", "2026-08-21 03:11:00", false, false},
		{"login IP missing", "203.0.113.9 root 1200 次", "root @ (本地/控制台)", "new user: name=root", "2026-08-21 03:11:00", false, false},
		{"different new account without IP", "203.0.113.9 root 1200 次", "root @ 203.0.113.9 (pts/2)", "new user: name=operator", "2026-08-21 03:11:00", true, false},
		{"out of window", "203.0.113.9 root 1200 次", "root @ 203.0.113.9 (pts/2)", "new user: name=root, actor=root", "2026-08-22 03:11:01", false, false},
		{"before brute force", "203.0.113.9 root 1200 次", "root @ 203.0.113.9 (pts/2)", "new user: name=root, actor=root", "2026-08-20 03:10:59", false, false},
		{"missing time", "203.0.113.9 root 1200 次", "root @ 203.0.113.9 (pts/2)", "new user: name=root, actor=root", "", false, false},
		{"unknown creation actor", "203.0.113.9 root 1200 次", "root @ 203.0.113.9 (pts/2)", "new user", "2026-08-21 03:11:00", true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := &model.ScanResult{EventLogs: []model.EventLogItem{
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
	id := shared.EventLoginIdentity("host sshd: Failed password for invalid user root from 203.0.113.9 port 22")
	other := shared.EventLoginIdentity("host sshd: Failed password for guest from 203.0.113.9 port 22")
	at := time.Date(2026, 8, 20, 3, 0, 0, 0, time.Local)
	f := shared.FailureTimes{}
	for i := 0; i < shared.MinBruteFailures-1; i++ {
		f.Add(id, at.Add(time.Duration(i)*time.Minute))
	}
	f.Add(other, at)
	f.Add(id, at.Add(-3*shared.CorrelationWindow))
	if got := f.Bursts(); len(got) != 0 {
		t.Fatal(got)
	}
	f.Add(id, at.Add(4*time.Minute))
	r := &model.ScanResult{EventLogs: []model.EventLogItem{
		{Time: shared.FmtTime(at), Channel: "auth.log", Category: "登录失败 / 爆破", LoginFailures: f.Bursts()},
		{Time: shared.FmtTime(at.Add(5 * time.Minute)), Channel: "wtmp", Category: "登录成功会话", Detail: "root @ 203.0.113.9 (pts/2)"},
	}}
	if got := CollectCorrelations(r); len(got) != 1 || got[0].Category != "研判:疑似爆破成功入侵" {
		t.Fatal(got)
	}
}

func TestCorrelationsRequireQualifiedFailureBurst(t *testing.T) {
	id := shared.EventLoginIdentity("Failed password for root from 203.0.113.9 port 22")
	start := time.Date(2026, 8, 20, 3, 0, 0, 0, time.UTC)
	f := shared.FailureTimes{}
	for i := 0; i <= shared.MinBruteFailures; i++ {
		f.Add(id, start.Add(time.Duration(i)*time.Minute))
	}
	qualified := start.Add(time.Duration(shared.MinBruteFailures-1) * time.Minute)
	for _, tt := range []struct {
		name string
		at   time.Time
		want int
	}{
		{"before fifth failure", qualified.Add(-time.Second), 0},
		{"at fifth failure", qualified, 3},
		{"after fifth failure", qualified.Add(time.Second), 3},
		{"past last failure window", qualified.Add(time.Minute + shared.CorrelationWindow + time.Second), 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			at := tt.at.Format(time.RFC3339)
			r := &model.ScanResult{EventLogs: []model.EventLogItem{
				{Channel: "auth.log", Category: "登录失败 / 爆破", LoginFailures: f.Bursts()},
				{Time: at, Channel: "wtmp", Category: "登录成功会话", Detail: "root @ 203.0.113.9 (pts/2)"},
				{Time: at, Channel: "auth.log", Category: "新建用户", Detail: "new user: name=operator, actor=root"},
			}}
			if got := CollectCorrelations(r); len(got) != tt.want {
				t.Fatalf("got %v, want %d correlations", got, tt.want)
			}
		})
	}
}

func TestBruteForceLoginCreationChain(t *testing.T) {
	start := time.Date(2026, 8, 20, 3, 0, 0, 0, time.UTC)
	f := shared.FailureTimes{}
	id := shared.EventLoginIdentity("Failed password for root from 203.0.113.9 port 22")
	for i := 0; i < shared.MinBruteFailures; i++ {
		f.Add(id, start.Add(time.Duration(i)*time.Minute))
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
		{"attribution unavailable", "root @ 203.0.113.9", "new user: name=root, auid=4294967295", 6 * time.Minute, 0, ""},
		{"wrong creator", "root @ 203.0.113.9", "new user: name=root, addr=203.0.113.9, actor=guest", 6 * time.Minute, 0, ""},
		{"wrong creator UID", "root @ 203.0.113.9", "new user: name=root, addr=203.0.113.9, auid=1000", 6 * time.Minute, 0, ""},
		{"wrong login IP", "root @ 203.0.113.10", "new user: name=operator", 6 * time.Minute, 0, ""},
		{"wrong creation IP", "root @ 203.0.113.9", "new user: name=operator, addr=203.0.113.10", 6 * time.Minute, 0, ""},
		{"wrong login account", "guest @ 203.0.113.9", "new user: name=operator", 6 * time.Minute, 0, ""},
		{"login IP unavailable", "root @ (本地/控制台)", "new user: name=operator", 6 * time.Minute, 0, ""},
		{"creation before login", "root @ 203.0.113.9", "new user: name=operator", 4*time.Minute + 30*time.Second, 0, ""},
		{"creation outside burst window", "root @ 203.0.113.9", "new user: name=operator", shared.CorrelationWindow + 5*time.Minute, 0, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			loginTime := start.Add(5 * time.Minute).Format(time.RFC3339)
			scan := &model.ScanResult{EventLogs: []model.EventLogItem{
				{Time: start.Add(tt.createOffset).Format(time.RFC3339), Channel: "auth.log", Category: "新建用户", Detail: tt.created},
				{Time: loginTime, Channel: "wtmp", Category: "登录成功会话", Detail: tt.login},
				{Channel: "auth.log", Category: "登录失败 / 爆破", LoginFailures: f.Bursts()},
			}, Accounts: []model.AccountItem{{Username: "root", UID: 0}}}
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
		{"same account outside window", "auth.log", "2026-08-21T03:12:06Z", "name=operator, actor=root", `acct="operator" addr=203.0.113.10 auid=0`, 1, 75},
		{"different accounts", "auth.log", auditAt, "name=another, actor=root", `acct="operator" addr=203.0.113.10 auid=0`, 1, 75},
		{"no audit account", "auth.log", auditAt, "name=operator, actor=root", "addr=203.0.113.10 auid=0", 1, 75},
		{"no audit event", "auth.log", auditAt, "name=operator", "", 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := &model.ScanResult{
				EventLogs: []model.EventLogItem{
					{Time: "2026-08-21T03:10:00Z", Channel: "btmp", Category: "失败登录来源(爆破)", Detail: "203.0.113.9 root 10 次"},
					{Time: "2026-08-21T03:11:00Z", Channel: "wtmp", Category: "登录成功会话", Detail: "root @ 203.0.113.9"},
					{Time: tt.textAt, Channel: tt.channel, Category: "新建用户", Detail: "host useradd[42]: new user: " + tt.text},
				},
				Accounts: []model.AccountItem{{Username: "root", UID: 0}},
			}
			if tt.audit != "" {
				r.EventLogs = append(r.EventLogs, model.EventLogItem{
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
			r := &model.ScanResult{
				EventLogs: []model.EventLogItem{
					{Time: "2026-08-21T03:10:00Z", Channel: "btmp", Category: "失败登录来源(爆破)", Detail: "203.0.113.9 root 10 次"},
					{Time: loginAt, Channel: "journald", Category: "SSH 登录成功", Detail: "Accepted publickey for root from 203.0.113.9 port 22"},
					{Time: tt.audit, Channel: "auditd", Category: "新建用户", Detail: `acct="operator" addr=203.0.113.9 auid=0`},
					{Time: tt.syslog, Channel: "auth.log", Category: "新建用户", Detail: "host useradd[42]: new user: name=operator"},
				},
				Accounts: []model.AccountItem{{Username: "root", UID: 0}},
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
