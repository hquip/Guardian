package rules

import (
	"encoding/base64"
	"testing"

	"guardian/model"
)

func TestSigmaMultiDocument(t *testing.T) {
	input := `title: Process example
id: example-id
level: high
tags: [attack.execution, attack.t1059]
logsource:
  product: windows
  category: process_creation
detection:
  selection_image:
    Image|endswith: '\example.exe'
  selection_arguments:
    CommandLine|contains|all: ['--first', '--second']
  selection_encoded:
    CommandLine|base64offset|contains: 'encoded marker'
  filter:
    User|re|i: '^DOMAIN\\trusted$'
  condition: selection_image and (1 of selection_arg* or selection_encoded) and not filter
---
title: Unsupported
logsource: {product: macos, service: audit}
detection: {selection: {Image: bar}, condition: selection}
---
title: Bad modifier
logsource: {category: webserver}
detection: {selection: {cs-uri|expand: bar}, condition: selection}
---
title: Web example
logsource: {category: webserver}
detection:
  selection: {cs-method: 'GET', cs-uri|startswith: '/test?'}
  marker: {cs-uri|contains: 'q=foo\*bar'}
  condition: all of them
`
	list, skipped := ParseSigma("fixture.yml", []byte(input))
	if len(list) != 2 || len(skipped) != 2 || skipped[0].Rule != "Unsupported" || skipped[1].Rule != "Bad modifier" {
		t.Fatalf("rules=%v skipped=%v", list, skipped)
	}
	event := SigmaEvent{Channel: "Microsoft-Windows-Sysmon/Operational", EventID: 1,
		Fields: map[string]string{"image": "C:\\TMP\\EXAMPLE.EXE", "commandline": "--first --second", "user": "DOMAIN\\victim"}}
	if !list[0].Matches(event) {
		t.Fatal("process rule did not match")
	}
	event.Fields["commandline"] = "--first"
	if list[0].Matches(event) {
		t.Fatal("contains|all matched with a missing argument")
	}
	for _, prefix := range []string{"", "x", "xy"} {
		event.Fields["commandline"] = base64.StdEncoding.EncodeToString([]byte(prefix + "encoded marker trailing"))
		if !list[0].Matches(event) {
			t.Fatalf("encoded match missed at alignment %d", len(prefix))
		}
	}
	event.Fields["user"] = "DOMAIN\\TRUSTED"
	if list[0].Matches(event) {
		t.Fatal("negated filter was ignored")
	}
	event.Fields["user"] = "DOMAIN\\victim"
	event.EventID = 3
	if list[0].Matches(event) {
		t.Fatal("process rule was applied to a network event")
	}
	web := SigmaEvent{Stream: SigmaWeb, Fields: map[string]string{"cs-method": "GET", "cs-uri": "/test?q=foo*bar"}}
	ev := NewSigmaEvaluator(list, true, model.SourceScope{})
	ev.Observer()(web)
	if got := ev.Findings(model.SourceScope{}); len(got) != 1 || got[0].SigmaRule.Title != "Web example" {
		t.Fatalf("unexpected findings: %+v", got)
	}
	web.Fields["cs-uri"] = "/test?q=fooXbar"
	if list[1].Matches(web) {
		t.Fatal("escaped wildcard was treated as a wildcard")
	}
}

func TestSigmaDeduplicatesMatchingRecordsBeforeLimit(t *testing.T) {
	rule := &Sigma{Title: "test", match: func(e SigmaEvent) bool { return e.Fields["type"] != "CWD" }}
	ev := &SigmaEvaluator{streams: map[string][]*Sigma{SigmaAuditd: {rule}}, read: map[string]int{}}
	event := SigmaEvent{Stream: SigmaAuditd, Channel: "auditd", RecordKey: "audit(100.0:42)", Fields: map[string]string{"type": "CWD"}}
	ev.observe(event)
	event.Fields["type"] = "SYSCALL"
	for range 301 {
		ev.observe(event)
	}
	event.RecordKey = "audit(100.0:43)"
	ev.observe(event)
	if len(ev.hits) != 2 || ev.limited {
		t.Fatalf("hits=%d limited=%v; want two unique findings", len(ev.hits), ev.limited)
	}
}
