//go:build linux

package collector

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoginCorrelationSourceFormats(t *testing.T) {
	data := make([]byte, utmpRecordSize)
	copy(data[76:332], "reverse-dns.example")
	copy(data[348:364], net.ParseIP("203.0.113.9").To4())
	path := filepath.Join(t.TempDir(), "wtmp")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	sessions := parseUtmp(path)
	if len(sessions) != 1 || sessions[0].source() != "203.0.113.9" {
		t.Fatal(sessions)
	}

	event := newJournalEvent("2026-08-20T03:11:00+0800 host sshd[3]: Accepted password for root from 203.0.113.9 port 12345", "SSH 登录成功", riskAccumulator{})
	at := correlationTime(event)
	if !at.Equal(time.Date(2026, 8, 19, 19, 11, 0, 0, time.UTC)) {
		t.Fatal(event.Time, at)
	}
}
