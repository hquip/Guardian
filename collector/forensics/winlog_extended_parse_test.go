package forensics

import (
	"strings"
	"testing"

	"guardian/model"
)

func TestScoreWinExtEventsSecurity(t *testing.T) {
	logon := func(user, ip, typ string) winExtEvent {
		return winExtEvent{Channel: "Security", ID: 4624, Data: map[string]string{"TargetUserName": user, "IpAddress": ip, "LogonType": typ}}
	}
	events := []winExtEvent{
		logon("Alice", "::ffff:192.0.2.1", "3"), logon("ALICE", "192.0.2.1", "3"),
		logon("Alice", "192.0.2.2", "3"), logon("MACHINE$", "192.0.2.1", "3"),
		logon("", "", "3"), logon("Alice", "", "10"), logon("Alice", "", "9"),
		{Channel: "Security", ID: 4768},
		{Channel: "Security", ID: 4769, Data: map[string]string{"TicketEncryptionType": "0x17", "Status": "0x0"}},
		{Channel: "Security", ID: 4769, Data: map[string]string{"TicketEncryptionType": "0x12"}},
		{Channel: "Security", ID: 4776, Data: map[string]string{"Status": "0x0"}},
		{Channel: "Security", ID: 4776},
		{Channel: "Security", ID: 4776, Data: map[string]string{"Status": "0xC000006A", "Workstation": "WS1"}},
	}
	for i := 0; i < 5; i++ {
		events = append(events, winExtEvent{Channel: "Security", ID: 4771})
	}
	items := scoreWinExtEvents(events)
	if len(items) != 8 {
		t.Fatalf("got %#v", items)
	}
	for i, want := range []string{"网络登录", "网络登录", "NewCredentials 登录", "Kerberos TGT 请求", "Kerberos RC4 服务票据", "Kerberos 服务票据请求", "Kerberos 预认证失败", "NTLM 认证失败"} {
		if items[i].Category != want {
			t.Errorf("item %d: got %q, want %q", i, items[i].Category, want)
		}
	}
	if !strings.Contains(items[6].Detail, "5 次") || !strings.Contains(items[7].Detail, "1 次") {
		t.Fatalf("incorrect aggregation: %#v", items[6:])
	}
}

func TestWinExtWMISCMSubscription(t *testing.T) {
	for _, tc := range []struct {
		namespace, filter, consumer string
		want                        model.RiskLevel
	}{
		{"//./root/subscription", "SCM Event Log Filter", `NTEventLogEventConsumer="SCM Event Log Consumer"`, model.RiskLow},
		{"//./root/subscription", "SCM Event Log Filter", `CommandLineEventConsumer="SCM Event Log Consumer"`, model.RiskHigh},
		{"//./root/subscription", "BVTFilter", `NTEventLogEventConsumer="SCM Event Log Consumer"`, model.RiskHigh},
		{"//./root/other", "SCM Event Log Filter", `NTEventLogEventConsumer="SCM Event Log Consumer"`, model.RiskHigh},
		{"", "", "", model.RiskHigh},
	} {
		items := scoreWinExtEvents([]winExtEvent{{Channel: winExtWMI, ID: 5861, Data: map[string]string{
			"Namespace": tc.namespace, "ESS": tc.filter, "CONSUMER": tc.consumer,
		}}})
		if len(items) != 1 || items[0].RiskLevel != tc.want {
			t.Errorf("%+v: unexpected event scores %+v", tc, items)
		}
	}
}

func TestWinExtWinRM(t *testing.T) {
	for _, tc := range []struct {
		name string
		id   int
		data map[string]string
		msg  string
		want string
	}{
		{"client session", 6, map[string]string{"connection": "https://remote.example.test:5986/wsman"}, "Creating WSMan session", "connection=https://remote.example.test:5986/wsman | Creating WSMan session"},
		{"server shell", 91, map[string]string{"resourceUri": "http://schemas.microsoft.com/powershell/Microsoft.PowerShell"}, "", "resourceUri=http://schemas.microsoft.com/powershell/Microsoft.PowerShell"},
		{"server authentication", 169, map[string]string{"username": `LAB\User`, "authenticationMechanism": "Negotiate"}, "", `authenticationMechanism=Negotiate，username=LAB\User`},
		{"missing XML fields", 169, nil, "Authentication event", "Authentication event"},
		{"unrelated event", 170, map[string]string{"connection": "ignored"}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := scoreWinExtEvents([]winExtEvent{{Channel: winExtWinRM, ID: tc.id, Msg: tc.msg, Data: tc.data}})
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("want no event, got %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].EventID != tc.id || got[0].Detail != tc.want || got[0].RiskLevel != model.RiskLow {
				t.Fatalf("want low-risk event %d with detail %q, got %+v", tc.id, tc.want, got)
			}
		})
	}
}

func TestWinExtNTLMValidation(t *testing.T) {
	event := func(status, user, workstation string) winExtEvent {
		return winExtEvent{Channel: "Security", ID: 4776, Data: map[string]string{"Status": status, "TargetUserName": user, "Workstation": workstation}}
	}
	items := scoreWinExtEvents([]winExtEvent{
		event("0x0", "Alice", "PC1"), event("0X00000000", "alice", "pc1"), event("0x00000000", "Alice", "PC2"),
		event("0x0", "PC1$", "PC1"), event("0x0", "", "PC1"), event("", "Alice", "PC1"), event("0xc000006a", "Alice", "PC1"),
	})
	if len(items) != 3 || items[0].Category != "NTLM 凭据验证成功" || items[1].Category != items[0].Category ||
		!strings.Contains(items[1].Detail, "PC2") || items[2].Category != "NTLM 认证失败" || !strings.Contains(items[2].Detail, "1 次") {
		t.Fatalf("unexpected NTLM findings: %#v", items)
	}
}

func TestScoreWinExtEventsChannels(t *testing.T) {
	for channel, records := range winExtFindings {
		for id, want := range records {
			items := scoreWinExtEvents([]winExtEvent{{Channel: channel, ID: id, Data: map[string]string{"Address": "192.0.2.1"}}})
			if len(items) != 1 || items[0].Category != want.category || items[0].RiskScore != want.score {
				t.Errorf("%s %d: got %#v", channel, id, items)
			}
		}
	}
	for _, tc := range []struct {
		e     winExtEvent
		score int
	}{
		{winExtEvent{Channel: winExtTasks, ID: 106, Data: map[string]string{"TaskName": `\Vendor\Job`}}, 40},
		{winExtEvent{Channel: winExtTasks, ID: 140, Data: map[string]string{"TaskName": `\Microsoft\Windows\Update`}}, 0},
		{winExtEvent{Channel: winExtTasks, ID: 200, Data: map[string]string{"TaskName": `\Microsoft\Windows\Update`, "ActionName": `C:\Users\A\bad.exe`}}, 70},
		{winExtEvent{Channel: "Application", ID: 1033, Provider: "MsiInstaller"}, 20},
		{winExtEvent{Channel: "Application", ID: 1000, Provider: "Application Error"}, 25},
		{winExtEvent{Channel: "Application", ID: 1000, Provider: "AnotherProvider"}, 0},
		{winExtEvent{Channel: "Other", ID: 1116}, 0},
	} {
		items := scoreWinExtEvents([]winExtEvent{tc.e})
		if (tc.score == 0 && len(items) != 0) || (tc.score != 0 && (len(items) != 1 || items[0].RiskScore != tc.score)) {
			t.Errorf("event %#v: got %#v, want score %d", tc.e, items, tc.score)
		}
	}
	if len(scoreWinExtEvents(nil)) != 0 {
		t.Fatal("empty input produced findings")
	}
}

func TestWinExtLSMAddressFiltering(t *testing.T) {
	for id := 21; id <= 25; id++ {
		for _, address := range []string{"LOCAL", " local ", "", " \t", "192.0.2.1", "2001:db8::1"} {
			out := scoreWinExtEvents([]winExtEvent{{Channel: winExtLSM, ID: id, Data: map[string]string{"Address": address}}})
			want := address == "192.0.2.1" || address == "2001:db8::1" || (id == 23 && strings.TrimSpace(address) == "")
			if (len(out) == 1) != want {
				t.Errorf("event %d with address %q: got %#v, want RDP finding %t", id, address, out, want)
			}
		}
	}
	if out := scoreWinExtEvents([]winExtEvent{{Channel: winExtLSM, ID: 23}}); len(out) != 1 {
		t.Fatalf("logoff without Address: got %#v, want one RDP finding", out)
	}
}

func TestWinExtSysmonEvidence(t *testing.T) {
	for _, tc := range []struct {
		id       int
		key, val string
		score    int
	}{
		{1, "Image", `C:\Users\User\x.exe`, 35}, {3, "Image", `C:\Tools\frpc.exe`, 45},
		{7, "ImageLoaded", `C:\Temp\x.dll`, 55}, {8, "TargetImage", `C:\Windows\System32\lsass.exe`, 90},
		{8, "TargetImage", `C:\Windows\System32\notepad.exe`, 65}, {10, "TargetImage", `C:\Windows\System32\lsass.exe`, 65},
		{10, "TargetImage", "lsass.exe.bak", 0}, {11, "TargetFilename", `C:\Temp\x.exe`, 45},
		{12, "TargetObject", `HKLM\System\CurrentControlSet\Services\X`, 50},
		{13, "TargetObject", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\X`, 50},
		{14, "NewName", `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell`, 50},
		{15, "TargetFilename", `C:\Temp\doc.txt:payload`, 55},
		{15, "TargetFilename", `C:\Temp\doc.txt:Zone.Identifier:$DATA`, 0},
		{19, "", "", 55}, {20, "", "", 55}, {21, "", "", 85},
		{22, "Image", `C:\Users\User\x.exe`, 45},
	} {
		finding := winExtSysmonFinding(winExtEvent{ID: tc.id, Data: map[string]string{tc.key: tc.val}})
		if finding.score != tc.score {
			t.Errorf("event %d: got %d, want %d", tc.id, finding.score, tc.score)
		}
	}
}
