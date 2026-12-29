package collector

import (
	"reflect"
	"testing"
)

func TestCollectCorrelationsLinux(t *testing.T) {
	r := &ScanResult{
		Host: HostInfo{OS: "linux"},
		EventLogs: []EventLogItem{
			{Channel: "btmp", Detail: "203.0.113.1 user"},
			{Channel: "wtmp", Category: "登录成功会话", Detail: "203.0.113.1 user", RiskReasons: []string{"公网地址"}},
			{Category: "新建用户"},
		},
		Persistence: []PersistenceItem{{Category: "反弹shell"}, {Category: "无文件进程(deleted)"}},
	}
	var got []string
	for _, e := range CollectCorrelations(r) {
		got = append(got, e.Category)
	}
	want := []string{"研判:疑似爆破成功入侵", "研判:疑似后门账号", "研判:活动反弹shell", "研判:无文件驻留进程"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestCollectCorrelationsWindows(t *testing.T) {
	failure := EventLogItem{Channel: "Security", EventID: 4625, Time: "2026-01-01 09:00:00",
		Detail: "登录账号=User；来源IP=203.0.113.4；failed", RiskScore: 50}
	success := EventLogItem{Channel: "Security", EventID: 4624, Time: "2026-01-01 09:02:00",
		Detail: "登录账号=user；来源IP=203.0.113.4；success"}
	rules := []struct {
		category string
		result   ScanResult
		level    RiskLevel
	}{
		{"Windows 疑似爆破成功入侵", ScanResult{EventLogs: []EventLogItem{failure, success}}, RiskHigh},
		{"Windows 疑似爆破后建立后门账号", ScanResult{EventLogs: []EventLogItem{failure,
			{Channel: "Security", EventID: 4732, Time: "2026-01-01 09:10:00", Category: "加入本地组",
				Detail: "账户 user 加入本地组 Administrators — 特权组提权(T1098)", RiskScore: 70, RiskLevel: RiskHigh}}}, RiskHigh},
		{"Windows 疑似爆破后建立后门账号", ScanResult{EventLogs: []EventLogItem{failure,
			{Channel: "Security", EventID: 4732, Time: "2026-01-01 09:10:00", Category: "加入本地组",
				Detail: "账户 user 加入本地组 Backup Operators — 特权组提权(T1098)", RiskScore: 70, RiskLevel: RiskHigh}}}, RiskHigh},
		{"Windows 清日志掩盖入侵痕迹", ScanResult{EventLogs: []EventLogItem{{Channel: "System", EventID: 104}},
			Persistence: []PersistenceItem{{Name: "startup", RiskLevel: RiskMedium}}}, RiskHigh},
		{"Windows 内存注入/C2通道与网络活动关联", ScanResult{
			Processes:   []ProcessInfo{{PID: 22, RiskLevel: RiskHigh, RiskReasons: []string{"模块踩踏: foo.dll"}}},
			Connections: []Connection{{PID: 22, RemoteAddr: "203.0.113.9", RiskLevel: RiskMedium}}}, RiskHigh},
		{"Windows 内存注入/C2通道与网络活动关联", ScanResult{
			Persistence: []PersistenceItem{{Category: winPipeCategory, Name: "msagent_example", RiskLevel: RiskHigh}},
			NetRecon:    []NetReconItem{{Kind: "SMB", Value: "203.0.113.9", RiskLevel: RiskMedium}}}, RiskMedium},
		{"Windows 落地执行与持久化/反取证关联", ScanResult{
			ExecArtifacts: []ExecArtifactItem{{Source: "$MFT", Name: "example.exe", RiskLevel: RiskLow}},
			Processes:     []ProcessInfo{{Name: "example.exe", Exe: `C:\Temp\example.exe`, RiskLevel: RiskMedium}}}, RiskHigh},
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
	for _, r := range []*ScanResult{
		nil, {},
		{EventLogs: []EventLogItem{failure, mismatch}},
		{EventLogs: []EventLogItem{failure, reversed}},
		{EventLogs: []EventLogItem{failure,
			{Channel: "Security", EventID: 4732, Time: "2026-01-01 09:10:00", Category: "加入本地组",
				Detail: "账户 user 加入本地组 Users", RiskScore: 35, RiskLevel: RiskMedium}}},
		{Host: HostInfo{OS: "linux"}, EventLogs: []EventLogItem{failure, success}},
		{Host: HostInfo{OS: "windows"}, EventLogs: []EventLogItem{{Channel: "System", EventID: 104, Category: "应用日志被清除"}},
			Persistence: []PersistenceItem{{RiskLevel: RiskHigh}}},
		{Host: HostInfo{OS: "windows"}, Processes: []ProcessInfo{{PID: 10, RiskLevel: RiskHigh, RiskReasons: []string{"反射注入"}}},
			Connections: []Connection{{PID: 11, RiskLevel: RiskHigh, RemoteAddr: "203.0.113.1"}}},
		{Host: HostInfo{OS: "windows"}, Processes: []ProcessInfo{{PID: 10, RiskLevel: RiskMedium, RiskReasons: []string{
			"进程路径可疑", "反射注入", "（本机共 20 个进程存在相同内存特征，疑似安全软件/输入法/加速器等向全局注入而非定向攻击，已降级为关注）",
		}}}, Connections: []Connection{{PID: 10, RiskLevel: RiskHigh, RemoteAddr: "203.0.113.1"}}},
	} {
		if got := CollectCorrelations(r); len(got) != 0 {
			t.Fatalf("unexpected correlation: %+v", got)
		}
	}
}

func TestCollectCorrelationsWindowsSingleFailedLogon(t *testing.T) {
	r := ScanResult{Host: HostInfo{OS: "windows"}, EventLogs: []EventLogItem{
		{Channel: "Security", EventID: 4625, Time: "2026-01-01 09:00:00", Category: "爆破来源 IP",
			Detail: "来源IP=203.0.113.4；来源 203.0.113.4 共 1 次登录失败", RiskScore: 30, RiskLevel: RiskMedium},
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
		result ScanResult
		want   RiskLevel
	}{
		{"process path", ScanResult{Processes: []ProcessInfo{{Exe: path, RiskLevel: RiskMedium}}}, RiskHigh},
		{"persistence command", ScanResult{Persistence: []PersistenceItem{{Command: `"` + path + `" --run`, RiskLevel: RiskMedium}}}, RiskHigh},
		{"partial name", ScanResult{Processes: []ProcessInfo{{Exe: path + ".bak", RiskLevel: RiskMedium}}}, RiskMedium},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.result.Host.OS = "windows"
			tc.result.ExecArtifacts = []ExecArtifactItem{{Source: "$MFT", Name: `C:\Downloads\My Tool.exe`, RiskLevel: RiskLow}}
			if got := CollectCorrelations(&tc.result); len(got) != 1 || got[0].RiskLevel != tc.want ||
				got[0].Category != "Windows 落地执行与持久化/反取证关联" {
				t.Fatalf("want %s execution correlation, got %+v", tc.want, got)
			}
		})
	}
}

func TestCollectCorrelationsWindowsKeepsInWindowLogon(t *testing.T) {
	failure := EventLogItem{Channel: "Security", EventID: 4625, Time: "2026-01-01 09:00:00", RiskScore: 50,
		Detail: "来源IP=203.0.113.4；来源 203.0.113.4 共 5 次登录失败"}
	for _, category := range []string{"网络登录成功", "RDP 远程登录"} {
		earlier := EventLogItem{Channel: "Security", EventID: 4624, Time: "2026-01-01 09:05:00",
			Category: category, Detail: "登录账号=user；来源IP=203.0.113.4；success"}
		later := earlier
		later.Time = "2026-01-01 10:00:00"
		events := []EventLogItem{failure}
		if category == "RDP 远程登录" {
			events = append(events, later)
		}
		got := relatedWindowsLogons(events, []EventLogItem{later, earlier})
		if len(got) != 1 || got[0].Time != earlier.Time {
			t.Fatalf("%s: expected in-window login, got %+v", category, got)
		}
		r := ScanResult{Host: HostInfo{OS: "windows"}, EventLogs: append(events, got...)}
		if alerts := CollectCorrelations(&r); len(alerts) != 1 || alerts[0].RiskLevel != RiskHigh {
			t.Fatalf("%s: expected a high-confidence correlation, got %+v", category, alerts)
		}
		if duplicates := relatedWindowsLogons(r.EventLogs, []EventLogItem{earlier}); len(duplicates) != 0 {
			t.Fatalf("%s: duplicated an already-reported login: %+v", category, duplicates)
		}
	}
}
