package collector

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCollectTextAuthSourceAndSudo(t *testing.T) {
	const secure = "/var/log/secure"
	const summary = "文本认证日志(/var/log/auth.log, /var/log/secure)"
	for _, tt := range []struct {
		name   string
		lines  []string
		err    error
		state  SourceState
		source string
		count  int
	}{
		{"missing", nil, os.ErrNotExist, SourceNotFound, summary, 0},
		{"denied", nil, os.ErrPermission, SourceNoPermission, summary, 0},
		{"empty", nil, nil, SourceRead, secure, 0},
		{"partial", []string{"host sudo[1]: alice ; COMMAND=/usr/bin/true"}, errors.New("scan failed"), SourceNoPermission, secure, 1},
		{"sudo", []string{
			"host sudo: alice ; COMMAND=/usr/bin/true",
			"host sudo[1234]: alice ; COMMAND=/usr/bin/grep 'authentication failure'",
			"host sudo[abc]: alice ; COMMAND=/usr/bin/true",
			"host notsudo: alice ; COMMAND=/usr/bin/true",
			"host sudo[2222]: session opened",
		}, nil, SourceRead, secure, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tr := NewSourceTracker()
			got := collectTextAuth([]string{secure}, time.Time{}, tr.Scope(DimLogAudit, partSysLog),
				func(string) ([]string, error) { return tt.lines, tt.err })
			if len(got) != tt.count {
				t.Fatalf("got %+v, want %d events", got, tt.count)
			}
			dbAssertState(t, tr.List(), tt.source, tt.state)
			if tt.err == os.ErrPermission {
				dbAssertState(t, tr.List(), secure, SourceNoPermission)
			}
		})
	}
}

func TestUSBLogFileSource(t *testing.T) {
	const messages = "/var/log/messages"
	for _, tt := range []struct {
		name    string
		err     error
		limited bool
		count   int
		state   SourceState
	}{
		{"read", nil, false, 2, SourceRead},
		{"empty", nil, false, 0, SourceRead},
		{"limited", nil, true, 2, SourceHitLimit},
		{"denied", os.ErrPermission, false, 0, SourceNoPermission},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tr := NewSourceTracker()
			var r usbLogRead
			usbRecordLogFile(&r, tr.Scope(DimLogAudit, partSysLog), messages, tt.count, tt.limited, tt.err)
			dbAssertState(t, tr.List(), messages, tt.state)
			if tt.err != nil && (len(r.denied) != 1 || !strings.Contains(r.denied[0], messages) || strings.Contains(r.denied[0], "syslog:adm")) {
				t.Fatalf("unexpected permission detail: %v", r.denied)
			}
		})
	}
}

func TestSudoAuthLogDenials(t *testing.T) {
	for _, tag := range []string{"sudo:", "sudo[42]:"} {
		for _, tt := range []struct {
			message string
			allowed bool
		}{
			{"alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/true", true},
			{"alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/grep 'command not allowed'", true},
			{"alice : user NOT in sudoers ; TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/true", false},
			{"alice : command not allowed ; TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/true", false},
			{"alice : authentication failure ; TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/true", false},
			{"alice : 3 incorrect password attempts ; TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/true", false},
			{"pam_unix(sudo:session): session opened", false},
		} {
			if got := sudoAuthLogLine("host " + tag + " " + tt.message); got != tt.allowed {
				t.Errorf("%s %s: executed=%t, want %t", tag, tt.message, got, tt.allowed)
			}
		}
	}
}

func TestAuditRulesReadStatus(t *testing.T) {
	const main = "/etc/audit/audit.rules"
	const dir = "/etc/audit/rules.d"
	for _, tt := range []struct {
		name, body string
		fileState  SourceState
		dirErr     error
		empty      bool
	}{
		{"configured", "-w /etc/passwd -p wa", SourceRead, nil, false},
		{"empty", "# default\n-D\n-b 8192\n--backlog_wait_time 60000", SourceRead, nil, true},
		{"missing", "", SourceNotFound, os.ErrNotExist, false},
		{"directory denied", "", SourceRead, os.ErrPermission, false},
		{"file denied", "", SourceNoPermission, nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tr := NewSourceTracker()
			got := auditRulesEmpty(main, dir, tr.Scope(DimPersistence, "防御绕过"),
				func(string, int64) (string, SourceState, string) { return tt.body, tt.fileState, "" },
				func(string) ([]os.DirEntry, error) { return nil, tt.dirErr })
			if got != tt.empty {
				t.Fatalf("empty = %t, want %t", got, tt.empty)
			}
			dbAssertState(t, tr.List(), main, tt.fileState)
			if tt.dirErr == os.ErrPermission {
				dbAssertState(t, tr.List(), dir, SourceNoPermission)
			}
		})
	}
}
