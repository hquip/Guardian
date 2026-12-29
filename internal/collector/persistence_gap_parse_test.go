package collector

import (
	"strings"
	"testing"
)

func TestParseSystemdSettings(t *testing.T) {
	body := "[Unit]\nExecStart=/ignored\n[Service]\nExecStart=\nExecStart = /bin/demo \\\n# skipped\n arg\nEnvironment=LD_PRELOAD=/tmp/demo.so\nEnvironmentFile=-/opt/env\n[Timer]\nOnCalendar=daily\nOnBootSec=5m\nOnUnitActiveSec=1h\nOnStartupSec=10m"
	service, timer := parseSystemdSettings(body)
	if len(service) != 3 || service[0].value != "/bin/demo arg" || len(timer) != 4 {
		t.Fatalf("service=%+v timer=%+v", service, timer)
	}
	if got := systemdTimerSummary("demo.timer", timer); !strings.Contains(got, "OnCalendar=daily") || !strings.HasSuffix(got, "Unit=demo.service") {
		t.Fatal(got)
	}
	if a, b := parseSystemdSettings("# comment\n[Service]\ninvalid\nUnknown=ignored"); len(a)+len(b) != 0 {
		t.Fatalf("malformed input: %v %v", a, b)
	}
}

func TestParseSSHDEffectiveConfig(t *testing.T) {
	body := "permitrootlogin no\npermitemptypasswords no\npasswordauthentication yes\nauthorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\nauthorizedkeyscommand none\nforcecommand none\npermittunnel no\nallowtcpforwarding yes\ngatewayports no\nusepam yes\nport 22\nport 2222\nsubsystem sftp internal-sftp\nloglevel INFO\nport\n"
	got := parseSSHDEffectiveConfig(body)
	if len(got) != 13 || got[11] != (sshEffectiveSetting{"port", "2222"}) || got[12].value != "sftp internal-sftp" {
		t.Fatalf("settings: %+v", got)
	}
	if got := parseSSHDEffectiveConfig("\nsshd: invalid config\n# ignored\nport"); len(got) != 0 {
		t.Fatalf("malformed input: %+v", got)
	}
}
