package forensics

import (
	"testing"

	"guardian/rules"
)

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
	event := sigmaWindowsEvent("Security", "2026-01-01 00:00:00", "", "Microsoft-Windows-Security-Auditing", 4688, map[string]string{
		"NewProcessName": "C:\\example.exe", "ParentProcessName": "C:\\parent.exe",
		"CommandLine": "example.exe --demo", "SubjectDomainName": "TEST", "SubjectUserName": "op",
	})
	if !list[0].Matches(event) {
		t.Fatalf("did not match normalized event: %v", event)
	}
}
