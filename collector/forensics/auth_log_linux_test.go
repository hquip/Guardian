package forensics

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func TestStreamTextAuth(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.log")
	event := "host sudo[1]: alice ; COMMAND=/usr/bin/true\n"
	for _, tt := range []struct {
		name, data string
		want       int
		state      model.SourceState
	}{
		{"normal", strings.Repeat("x", 128<<10) + "\n" + event, 1, model.SourceRead},
		{"empty", "", 0, model.SourceRead},
		{"partial", event + strings.Repeat("x", 1<<20), 1, model.SourceNoPermission},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tt.data), 0600); err != nil {
				t.Fatal(err)
			}
			tr := model.NewSourceTracker()
			got := collectTextAuth([]string{path}, time.Time{}, tr.Scope(model.DimLogAudit, shared.PartSysLog), shared.VisitLinuxLines)
			if len(got) != tt.want {
				t.Fatalf("got %d events, want %d", len(got), tt.want)
			}
			dbAssertState(t, tr.List(), path, tt.state)
		})
	}
}

func TestHasTextAuthLog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.log")
	for _, tt := range []struct {
		name, data string
		found      bool
	}{
		{"normal", "first line\n" + strings.Repeat("x", 1<<20), true},
		{"empty", "", false},
		{"error", strings.Repeat("x", 1<<20), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tt.data), 0600); err != nil {
				t.Fatal(err)
			}
			tr := model.NewSourceTracker()
			if got := hasTextAuthLog([]string{filepath.Join(dir, "missing"), path}, tr.Scope(model.DimLogAudit, shared.PartSysLog)); got != tt.found {
				t.Fatalf("found=%t, want %t", got, tt.found)
			}
			if tt.name == "error" {
				dbAssertState(t, tr.List(), path, model.SourceNoPermission)
			} else if len(tr.List()) != 0 {
				t.Fatalf("unexpected source status: %v", tr.List())
			}
		})
	}
}

func BenchmarkStreamTextAuth(b *testing.B) {
	path := filepath.Join(b.TempDir(), "auth.log")
	line := "2026-01-01T00:00:00+00:00 host sshd[42]: Connection closed\n"
	data := strings.Repeat(line, (32<<20)/len(line))
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		collectTextAuth([]string{path}, time.Time{}, model.SourceScope{}, shared.VisitLinuxLines)
	}
}

func TestCollectTextAuthSourceAndSudo(t *testing.T) {
	const secure = "/var/log/secure"
	const summary = "文本认证日志(/var/log/auth.log, /var/log/secure)"
	for _, tt := range []struct {
		name   string
		lines  []string
		err    error
		state  model.SourceState
		source string
		count  int
	}{
		{"missing", nil, os.ErrNotExist, model.SourceNotFound, summary, 0},
		{"denied", nil, os.ErrPermission, model.SourceNoPermission, summary, 0},
		{"empty", nil, nil, model.SourceRead, secure, 0},
		{"partial", []string{"host sudo[1]: alice ; COMMAND=/usr/bin/true"}, errors.New("scan failed"), model.SourceNoPermission, secure, 1},
		{"sudo", []string{
			"host sudo: alice ; COMMAND=/usr/bin/true",
			"host sudo[1234]: alice ; COMMAND=/usr/bin/grep 'authentication failure'",
			"host sudo[abc]: alice ; COMMAND=/usr/bin/true",
			"host notsudo: alice ; COMMAND=/usr/bin/true",
			"host sudo[2222]: session opened",
		}, nil, model.SourceRead, secure, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tr := model.NewSourceTracker()
			got := collectTextAuth([]string{secure}, time.Time{}, tr.Scope(model.DimLogAudit, shared.PartSysLog),
				func(_ string, visit func(string) bool) (int, error) {
					for _, line := range tt.lines {
						visit(line)
					}
					return len(tt.lines), tt.err
				})
			if len(got) != tt.count {
				t.Fatalf("got %+v, want %d events", got, tt.count)
			}
			dbAssertState(t, tr.List(), tt.source, tt.state)
			if tt.err == os.ErrPermission {
				dbAssertState(t, tr.List(), secure, model.SourceNoPermission)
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
