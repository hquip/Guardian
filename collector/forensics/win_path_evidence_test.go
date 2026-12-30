package forensics

import (
	"encoding/json"
	"strings"
	"testing"

	"guardian/model"
)

func TestWindowsPathEvidenceProjection(t *testing.T) {
	proc := windowsPathEvidence("Security", 4688, map[string]string{
		"NewProcessId": "0x2b", "ProcessId": "0x20", "NewProcessName": `C:\Lab\runner.exe`, "ParentProcessName": `C:\IIS\w3wp.exe`,
		"CommandLine": `runner.exe -file C:\Lab\example.txt`, "SubjectUserName": "creator",
		"TargetUserName": "alice", "TargetDomainName": "LAB", "TargetUserSid": "S-1-5-21-1001", "TargetLogonId": "0x42",
	})
	if proc == nil || proc.PID != 43 || proc.ParentPID != 32 || proc.User != "alice" ||
		proc.Domain != "LAB" || proc.Image != `C:\Lab\runner.exe` || !strings.Contains(proc.Command, "example.txt") ||
		proc.ParentImage != `C:\IIS\w3wp.exe` || proc.LogonID != "0x42" {
		t.Fatalf("bad process projection: %+v", proc)
	}
	fallback := windowsPathEvidence("Security", 4688, map[string]string{
		"TargetUserName": "-", "TargetUserSid": "S-1-0-0", "SubjectUserName": "creator",
	})
	if fallback == nil || fallback.User != "creator" {
		t.Fatalf("wrong subject fallback: %+v", fallback)
	}
	task := windowsPathEvidence("Security", 4702, map[string]string{
		"TaskName": "Example", "TaskContentNew": `<?xml version="1.0" encoding="UTF-16"?><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions><Exec><Command>C:\Lab Files\runner.exe</Command><Arguments>/sample</Arguments></Exec></Actions></Task>`,
	})
	if task == nil || task.Object != "Example" || !strings.Contains(task.Command, `"C:\Lab Files\runner.exe" /sample`) {
		t.Fatalf("bad task projection: %+v", task)
	}
	items := scoreWinExtEvents([]winExtEvent{
		{Channel: winExtSysmon, ID: 1, Data: map[string]string{"ProcessId": "43", "ParentProcessId": "32", "Image": proc.Image}},
		{Channel: winExtSysmon, ID: 3, Data: map[string]string{"ProcessId": "43", "Image": proc.Image, "DestinationIp": "127.0.0.1", "DestinationPort": "9000"}},
		{Channel: winExtSysmon, ID: 13, Data: map[string]string{"TargetObject": `HKU\S-1-5-21-1001\Software\Microsoft\Windows\CurrentVersion\Run\Example`, "Details": proc.Image}},
	})
	if len(items) != 3 || items[0].WindowsEvidence == nil || items[0].WindowsEvidence.ParentPID != 32 ||
		items[1].WindowsEvidence == nil || items[1].WindowsEvidence.Port != 9000 ||
		items[2].WindowsEvidence == nil || items[2].WindowsEvidence.Command != proc.Image {
		t.Fatalf("Sysmon evidence discarded: %+v", items)
	}
	if w := windowsPathEvidence(winExtSysmon, 13, map[string]string{"TargetObject": `HKLM\Software\Example\CurrentVersion\Run\Demo`}); w != nil {
		t.Fatalf("unrelated registry key projected: %+v", w)
	}
	scripts := psScriptBlockEvidenceItems([]psScriptBlock{{Script: `& 'C:\Lab\runner.exe'`, Path: `C:\Lab\example.ps1`}}, true)
	if len(scripts) != 1 || scripts[0].WindowsEvidence == nil || scripts[0].WindowsEvidence.ScriptPath != `C:\Lab\example.ps1` {
		t.Fatalf("missing structured script context: %+v", scripts)
	}
	data, err := json.Marshal(model.EventLogItem{WindowsEvidence: proc})
	if err != nil || strings.Contains(string(data), "example.txt") {
		t.Fatalf("raw command leaked into JSON: %s (%v)", data, err)
	}
}

func TestWindowsAccountCreationProjectsTargetSID(t *testing.T) {
	const sid = "S-1-5-21-1-2-3-1002"
	w := windowsPathEvidence("Security", 4720, map[string]string{
		"TargetUserName": "operator", "TargetDomainName": "LAB", "TargetSid": sid,
	})
	if w == nil || w.SID != sid {
		t.Fatalf("account creation did not retain the target SID: %+v", w)
	}
}
