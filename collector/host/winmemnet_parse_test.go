package host

import (
	"strings"
	"testing"

	"guardian/model"
)

func TestAnalyzeNamedPipes(t *testing.T) {
	got := AnalyzeNamedPipes([]string{`\\.\pipe\MSSE-123-server`, "msse-123-server", "PSEXESVC", "RemCom_communicaton",
		"atsvc", "sliver-agent", "bruteratel-data", "eventlog", "normal", "mypsexesvc", "status_reports"})
	if len(got) != 7 || got[0].Name != "MSSE-123-server" || got[0].RiskLevel != model.RiskHigh ||
		got[1].Name != "PSEXESVC" || got[1].Category != "可疑命名管道" || got[3].RiskLevel != model.RiskLow {
		t.Fatalf("got %+v", got)
	}
	if got := AnalyzeNamedPipes(nil); len(got) != 0 {
		t.Fatalf("empty input: %+v", got)
	}
}

func TestAnalyzeLoadedDLLs(t *testing.T) {
	got := AnalyzeLoadedDLLs([]LoadedDLLInfo{
		{12, "LSASS.EXE", `C:\Other\plugin.dll`, "NotSigned", ""},
		{27, "sample.exe", `C:\Users\a\AppData\Local\Temp\plugin.dll`, "HashMismatch", "Example"},
		{11, "svchost.exe", `C:\Windows\System32\valid.dll`, "Valid", "Microsoft"},
		{13, "lsass.exe", `C:\Windows\System32\unreadable.dll`, "", ""},
		{14, "app.exe", `C:\Program Files\vendor\plugin.dll`, "NotSigned", ""},
		{15, "LSASS.EXE", `C:\Other\unreadable.dll`, "UnknownError", ""},
	})
	if len(got) != 2 || got[0].RiskLevel != model.RiskMedium || got[1].Category != "未签名DLL加载" ||
		!strings.Contains(got[1].Command, "PID 27") || !strings.Contains(got[1].Command, "Example") {
		t.Fatalf("got %+v", got)
	}
	if got := AnalyzeLoadedDLLs(nil); len(got) != 0 {
		t.Fatalf("empty input: %+v", got)
	}
}

func TestParseWinUDP(t *testing.T) {
	got := ParseWinUDPListeners([]WinUDPRow{
		{"::", 4444, 12, "sample", `C:\Temp\sample.exe`},
		{"0.0.0.0", 51820, 13, "vpn", `C:\Program Files\VPN\vpn.exe`},
		{"0.0.0.0", 500, 14, "svchost", `C:\Windows\System32\svchost.exe`},
		{"bad", 53, 2, "", ""}, {"127.0.0.1", 70000, 2, "", ""},
	})
	if len(got) != 3 || got[0].Value != "[::]:4444" || got[0].Kind != "UDP" ||
		got[0].RiskLevel != model.RiskMedium || got[1].RiskLevel != model.RiskLow || got[2].RiskLevel != model.RiskInfo {
		t.Fatalf("got %+v", got)
	}
	if got := ParseWinUDPListeners(nil); len(got) != 0 {
		t.Fatalf("empty input: %+v", got)
	}
}

func TestParseWinRoutes(t *testing.T) {
	got := ParseWinRoutes([]WinRouteRow{
		{"0.0.0.0/0", "192.168.1.1", "Ethernet", 15},
		{"0.0.0.0/0", "192.168.2.1", "Wi-Fi", 30},
		{"10.0.0.0/8", "0.0.0.0", "WireGuard Tunnel", 5},
		{"10.3.3.0/24", "0.0.0.0", "Status", 5},
		{"bad", "127.0.0.1", "Ethernet", 2},
	})
	if len(got) != 4 || got[0].Kind != "Route" || got[0].RiskLevel != model.RiskLow ||
		got[1].RiskLevel != model.RiskLow || got[2].RiskLevel != model.RiskLow || got[3].RiskLevel != model.RiskInfo {
		t.Fatalf("got %+v", got)
	}
	if got := ParseWinRoutes(nil); len(got) != 0 {
		t.Fatalf("empty input: %+v", got)
	}
}

func TestParseWinRoutesIPv6(t *testing.T) {
	rows := []WinRouteRow{
		{"0.0.0.0/0", "192.168.1.1", "Ethernet", 10},
		{"::/0", "fe80::1", "Ethernet", 10},
	}
	got := ParseWinRoutes(rows)
	if len(got) != 2 || got[0].RiskLevel != model.RiskInfo || got[1].RiskLevel != model.RiskInfo {
		t.Fatalf("one default gateway per family should be ordinary: %+v", got)
	}
	rows = append(rows,
		WinRouteRow{"::/0", "fe80::1", "Wi-Fi", 20},
		WinRouteRow{"::/0", "2001:db8::1", "Ethernet", 30},
		WinRouteRow{"fd00::/8", "::", "WireGuard Tunnel", 5},
		WinRouteRow{"fe80::/64", "::", "Ethernet", 5},
		WinRouteRow{"::/0", "192.168.1.1", "Ethernet", 5},
	)
	got = ParseWinRoutes(rows)
	if len(got) != 6 || got[0].RiskLevel != model.RiskInfo ||
		got[1].RiskLevel != model.RiskLow || got[2].RiskLevel != model.RiskLow || got[3].RiskLevel != model.RiskLow ||
		len(got[3].RiskReasons) != 2 || got[4].RiskLevel != model.RiskLow || got[5].RiskLevel != model.RiskInfo {
		t.Fatalf("unexpected IPv6 route findings: %+v", got)
	}
}

func TestParseWinSMB(t *testing.T) {
	got := ParseWinSMBSessions([]WinSMBSessionRow{
		{`\\203.0.113.40`, `EXAMPLE\Administrator`, 2},
		{"192.168.1.2", `EXAMPLE\user`, 1},
		{},
	}, []WinSMBOpenFileRow{
		{"192.168.1.2", `EXAMPLE\user`, `\\server\ADMIN$\setup.exe`, "setup.exe"},
		{"192.168.1.2", `EXAMPLE\user`, `C:\Users\AdminShare.txt`, ""},
		{"192.168.1.2", "", "", ""},
	})
	if len(got) != 4 || got[0].Value != "203.0.113.40" || len(got[0].RiskReasons) != 2 ||
		got[0].RiskLevel != model.RiskMedium || got[1].RiskLevel != model.RiskInfo || got[2].Kind != "SMB" ||
		got[2].RiskLevel != model.RiskMedium || got[3].RiskLevel != model.RiskInfo {
		t.Fatalf("got %+v", got)
	}
	if got := ParseWinSMBSessions(nil, nil); len(got) != 0 {
		t.Fatalf("empty input: %+v", got)
	}
}
