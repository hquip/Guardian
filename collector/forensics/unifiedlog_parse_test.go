package forensics

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestUnifiedLogSudoDenialPrefix(t *testing.T) {
	const log = `{"processImagePath":"/usr/bin/sudo","eventMessage":"test : USER=root ; COMMAND=/usr/bin/grep 'authentication failure'"}
{"processImagePath":"/usr/bin/sudo","eventMessage":"test : command not allowed ; USER=root ; COMMAND=/usr/bin/id"}
{"processImagePath":"/usr/bin/sudo","eventMessage":"test : a password is required"}`
	out, _, err := parseUnifiedLog(strings.NewReader(log), 10)
	if err != nil || len(out) != 3 || out[0].Category != "sudo 特权命令" ||
		out[1].Category != "sudo 认证或授权失败" || out[2].Category != "sudo 认证或授权失败" {
		t.Fatalf("out=%+v err=%v", out, err)
	}
}

func TestUnifiedLogSSHFailuresOutsideBurstWindow(t *testing.T) {
	var log strings.Builder
	for _, stamp := range []string{"2026-03-01T01:00:00Z", "2026-03-02T02:00:00Z", "2026-03-03T03:00:00Z", "2026-03-04T04:00:00Z", "2026-03-05T05:00:00Z"} {
		log.WriteString(`{"timestamp":"` + stamp + `","processImagePath":"/usr/sbin/sshd","eventMessage":"Failed password for test from 192.0.2.2 port 12345 ssh2"}` + "\n")
	}
	for range 5 {
		log.WriteString(`{"timestamp":"unknown","processImagePath":"/usr/sbin/sshd","eventMessage":"Invalid user other from 192.0.2.3 port 12345"}` + "\n")
	}
	out, n, err := parseUnifiedLog(strings.NewReader(log.String()), 20)
	if err != nil || n != 10 || len(out) != 2 {
		t.Fatalf("n=%d err=%v out=%+v", n, err, out)
	}
	for _, item := range out {
		if item.Category != "SSH 登录失败" || !strings.Contains(item.Detail, "5 次失败") {
			t.Errorf("%+v", item)
		}
	}
}

func TestUnifiedLogSSHAlertUsesBurstTime(t *testing.T) {
	var log strings.Builder
	for _, stamp := range []string{"2026-03-01T01:00:00Z", "2026-03-05T05:00:00Z", "2026-03-05T05:01:00Z",
		"2026-03-05T05:02:00Z", "2026-03-05T05:03:00Z", "2026-03-05T05:04:00Z", "2026-03-09T09:00:00Z"} {
		log.WriteString(`{"timestamp":"` + stamp + `","processImagePath":"/usr/sbin/sshd","eventMessage":"Failed password for test from 192.0.2.2 port 12345 ssh2"}` + "\n")
	}
	out, _, err := parseUnifiedLog(strings.NewReader(log.String()), 20)
	want := time.Date(2026, 3, 5, 5, 4, 0, 0, time.UTC).Local().Format("2006-01-02 15:04:05")
	if err != nil || len(out) != 1 || out[0].Category != "SSH 疑似爆破" || out[0].Time != want {
		t.Fatalf("want burst at %s; out=%+v err=%v", want, out, err)
	}
	if !strings.Contains(out[0].Detail, "：5 次失败（最近一轮爆破：") {
		t.Fatalf("want five failures within the burst, excluding the two isolated failures: %s", out[0].Detail)
	}
}

func TestUnifiedLogParse(t *testing.T) {
	const ts = `"timestamp":"2026-03-05 12:30:01.000012-0700",`
	log := strings.Repeat("{"+ts+`"processImagePath":"/usr/libexec/sshd-session","eventMessage":"Failed password for test from 192.0.2.2 port 12345 ssh2"}`+"\n", 5) +
		`{"processImagePath":"/usr/sbin/sshd","eventMessage":"Accepted publickey for test from 192.0.2.3 port 12345 ssh2"}
{"processImagePath":"/usr/bin/sudo","eventMessage":"test : PWD=/tmp/foo ; USER=root ; COMMAND=/usr/bin/id"}
{"processImagePath":"/usr/bin/sudo","eventMessage":"test : 3 incorrect password attempts"}
{"processImagePath":"/usr/libexec/tccd","eventMessage":"AUTHREQ_RESULT: msgID=25.1, authValue=0, authReason=5,"}
{"processImagePath":"/usr/libexec/tccd","eventMessage":"AUTHREQ_RESULT: msgID=25.2, authValue=2, authReason=5,"}
{"processImagePath":"/usr/sbin/syspolicyd","eventMessage":"assessment denied"}
{"processImagePath":"/usr/sbin/syspolicyd","eventMessage":"Prepare error (21) on query: SELECT 1 FROM blocked_hashes"}
{"processImagePath":"/sbin/launchd","eventMessage":"COMMAND=/tmp/binary"}
{"count":12,"finished":1}`
	out, n, err := parseUnifiedLog(strings.NewReader(log), 100)
	if err != nil || n != 13 || len(out) != 8 || out[1].RiskScore != 30 {
		t.Fatalf("n=%d err=%v out=%+v", n, err, out)
	}
	if b := out[len(out)-1]; b.Category != "SSH 疑似爆破" || !strings.Contains(b.Detail, "192.0.2.2 / test：5") {
		t.Fatalf("%+v", b)
	}
	if out[6].Category != "macOS 可疑命令" {
		t.Fatalf("%+v", out[6])
	}
	if out, n, err := parseUnifiedLog(strings.NewReader("  \n"), 100); err != nil || n != 0 || len(out) != 0 {
		t.Fatalf("%v %d %v", out, n, err)
	}
	if out, _, err := parseUnifiedLog(strings.NewReader(log+"\n{broken"), 100); err == nil || len(out) != 8 {
		t.Fatalf("%v %v", out, err)
	}
	if _, _, err := parseUnifiedLog(strings.NewReader(log), 2); !errors.Is(err, errMacEventLimit) {
		t.Fatalf("%v", err)
	}
}
