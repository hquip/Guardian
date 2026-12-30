package forensics

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"guardian/rules"
)

func TestSigmaWindowsScheduledTaskFields(t *testing.T) {
	const row = `{"id":4698,"channel":"Security","data":{"TaskName":"\\FixtureTask","TaskContent":"<Task><Command>fixture.exe</Command></Task>"}}`
	var eventJSON struct {
		ID      int
		Channel string
		Data    map[string]string
	}
	if err := json.Unmarshal([]byte(row), &eventJSON); err != nil {
		t.Fatal(err)
	}
	list, skipped := rules.ParseSigma("task.yml", []byte(`title: Task fixture
logsource: {product: windows, service: security}
detection:
  selection: {EventID: 4698, TaskName: '\FixtureTask', TaskContent|contains: 'fixture.exe'}
  condition: selection
`))
	if len(list) != 1 || len(skipped) != 0 {
		t.Fatalf("rules=%v skipped=%v", list, skipped)
	}
	e := sigmaWindowsEvent(eventJSON.Channel, "", "", "", eventJSON.ID, 0, eventJSON.Data)
	if !list[0].Matches(e) {
		t.Fatalf("task rule did not match: %+v", e)
	}
}

func TestSigmaWindowsTaskSchedulerProcessStart(t *testing.T) {
	const input = `title: Task process fixture
logsource: {product: windows, service: taskscheduler}
detection:
  selection: {EventID: 129, Path|endswith: '\cscript.exe'}
  condition: selection
`
	list, skipped := rules.ParseSigma("task.yml", []byte(input))
	e := sigmaWindowsEvent(winExtTasks, "", "", "", 129, 4, map[string]string{
		"TaskName": "\\GuardianSigma53",
		"Path":     "C:\\Windows\\System32\\cscript.exe",
	})
	if len(list) != 1 || len(skipped) != 0 || !list[0].Matches(e) {
		t.Fatalf("rules=%v skipped=%v event=%+v", list, skipped, e)
	}
}

func TestSigmaWindowsPowerShellChannels(t *testing.T) {
	for _, tc := range []struct {
		logsource, channel, selection string
		id                            int
		fields                        map[string]string
	}{
		{"category: ps_classic_start", rules.SigmaWindowsPowerShellClassic,
			`Data|contains: 'HostApplication=fixture.exe', HostApplication: 'fixture.exe'`, 400,
			map[string]string{"Data": "EngineVersion=5.1\r\nHostApplication=fixture.exe"}},
		{"service: powershell-classic", rules.SigmaWindowsPowerShellClassic,
			`Data|contains: 'ProviderName=WSMan'`, 600, map[string]string{"Data": "ProviderName=WSMan"}},
		{"category: ps_script", rules.SigmaWindowsPowerShellCore,
			`ScriptBlockText|contains: 'Get-Date'`, 4104, map[string]string{"ScriptBlockText": "Get-Date"}},
		{"category: ps_module", rules.SigmaWindowsPowerShellCore,
			`Payload|contains: 'Get-Date', ContextInfo|contains: 'ConsoleHost'`, 4103,
			map[string]string{"Payload": "Get-Date", "ContextInfo": "HostName=ConsoleHost"}},
	} {
		t.Run(tc.logsource, func(t *testing.T) {
			input := "title: PS fixture\nlogsource: {product: windows, " + tc.logsource + "}\ndetection: {selection: {" + tc.selection + "}, condition: selection}"
			list, skipped := rules.ParseSigma("ps.yml", []byte(input))
			e := sigmaWindowsEvent(tc.channel, "", "", "", tc.id, 1, tc.fields)
			if len(list) != 1 || len(skipped) != 0 || !list[0].Matches(e) {
				t.Fatalf("rules=%v skipped=%v event=%+v", list, skipped, e)
			}
			e.EventID = 1
			if strings.HasPrefix(tc.logsource, "category:") && list[0].Matches(e) {
				t.Fatalf("unexpected match for wrong EventID: %+v", e)
			}
		})
	}
}

func TestSigmaWindowsPowerShellLongFields(t *testing.T) {
	for _, tc := range []struct {
		category, channel, field, suffix string
		id                               int
	}{
		{"ps_classic_start", rules.SigmaWindowsPowerShellClassic, "Data", "\nHostApplication=fixture.exe", 400},
		{"ps_module", rules.SigmaWindowsPowerShellCore, "Payload", "fixture.exe", 4103},
		{"ps_module", rules.SigmaWindowsPowerShellCore, "ContextInfo", "\nHostName=fixture.exe", 4103},
		{"ps_script", rules.SigmaWindowsPowerShell, "ScriptBlockText", "fixture.exe", 4104},
	} {
		t.Run(tc.field, func(t *testing.T) {
			input := "title: PS fixture\nlogsource: {product: windows, category: " + tc.category +
				"}\ndetection: {selection: {EventID: %d}, marker: {" + tc.field +
				"|endswith: fixture.exe}, condition: %s}"
			data := map[string]string{tc.field: strings.Repeat("x", psScriptTextLimit+1) + tc.suffix}
			event := sigmaWindowsEvent(tc.channel, "", "", "", tc.id, 1, data)
			for condition, want := range map[string]bool{"selection and marker": true, "selection and not marker": false} {
				list, skipped := rules.ParseSigma("ps.yml", []byte(fmt.Sprintf(input, tc.id, condition)))
				if len(list) != 1 || len(skipped) != 0 || list[0].Matches(event) != want {
					t.Fatalf("condition %q: expected match=%v, rules=%v skipped=%v", condition, want, list, skipped)
				}
			}
		})
	}
}

func TestSigmaWindowsProcessAliases(t *testing.T) {
	doc := `title: Windows process from Security
logsource: {product: windows, category: process_creation}
detection:
  selection:
    Image|endswith: '\example.exe'
    ParentImage|endswith: '\parent.exe'
    CommandLine|contains: '--demo'
    User: 'TEST\op'
    EventID: 4688
  condition: selection
`
	list, skipped := rules.ParseSigma("test.yml", []byte(doc))
	if len(list) != 1 || len(skipped) != 0 {
		t.Fatalf("rules=%v skipped=%v", list, skipped)
	}
	event := sigmaWindowsEvent("Security", "2026-01-01 00:00:00", "", "Microsoft-Windows-Security-Auditing", 4688, 1, map[string]string{
		"NewProcessName": "C:\\example.exe", "ParentProcessName": "C:\\parent.exe",
		"CommandLine": "example.exe --demo", "SubjectDomainName": "TEST", "SubjectUserName": "op",
	})
	if !list[0].Matches(event) {
		t.Fatalf("did not match normalized event: %v", event)
	}
}
