//go:build linux

package collector

import (
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAuditRotationMergeAndCutoff(t *testing.T) {
	dir := t.TempDir()
	current := "type=EXECVE msg=audit(1700000000.125:44): argc=3 a0=\"sh\" a1=\"-c\" a2=6563686f206f6b\n" +
		"type=USER_AUTH msg=audit(1700000001.0:45): pid=9 msg='acct=\"root\" addr=192.0.2.1 res=failed'\n"
	if err := os.WriteFile(filepath.Join(dir, "audit.log"), []byte(current), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "audit.log.1.gz"))
	if err != nil {
		t.Fatal(err)
	}
	g := gzip.NewWriter(f)
	_, err = g.Write([]byte("type=SYSCALL msg=audit(1700000000.125:44): exe=\"/bin/sh\" uid=0 auid=1000 comm=\"sh\" pid=7 ppid=6\n" +
		"type=CWD msg=audit(1700000000.125:44): cwd=\"/tmp\"\n" +
		"type=PATH msg=audit(1700000000.125:44): item=0 name=\"/bin/sh\"\n" +
		"type=EXECVE msg=audit(1699800000.0:43): argc=1 a0=\"old\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	tr := NewSourceTracker()
	scope := tr.Scope(DimLogAudit, partSysLog)
	got := readAuditEvents(dir, time.Unix(1700000002, 0).AddDate(0, 0, -1), scope)
	if len(got) != 2 || got[1].at.UnixNano() != time.Unix(1700000000, 125000000).UnixNano() {
		t.Fatalf("unexpected events: %+v", got)
	}
	for _, want := range []string{`cmd=sh -c "echo ok"`, `exe="/bin/sh"`, "uid=0", "auid=1000", "pid=7", "ppid=6", `cwd="/tmp"`, `path="/bin/sh"`} {
		if !strings.Contains(got[1].detail(), want) {
			t.Errorf("missing %q: %s", want, got[1].detail())
		}
	}
	if findings := auditLogFindings(got, scope); len(findings) != 1 || findings[0].Category != "认证失败" {
		t.Fatalf("unexpected findings: %+v", findings)
	}
	if all := readAuditEvents(dir, time.Time{}, scope); len(all) != 3 {
		t.Fatalf("no cutoff: %d", len(all))
	}
	if exec := auditExecArtifacts(got, scope); len(exec) != 1 || exec[0].Name != "/bin/sh" {
		t.Fatalf("exec: %+v", exec)
	}
}

func TestAuditMissingAndCorrupt(t *testing.T) {
	dir := t.TempDir()
	broken := filepath.Join(dir, "audit.log.1.gz")
	if err := os.WriteFile(broken, []byte("bad gzip"), 0600); err != nil {
		t.Fatal(err)
	}
	tr := NewSourceTracker()
	if got := readAuditEvents(dir, time.Time{}, tr.Scope(DimLogAudit, partSysLog)); len(got) != 0 {
		t.Fatal(got)
	}
	states := map[string]SourceState{}
	for _, status := range tr.List() {
		states[status.Source] = status.Status
	}
	if states[broken] != SourceHitLimit || states[filepath.Join(dir, "audit.log")] != SourceNotFound {
		t.Fatal(states)
	}
}

func TestAuditExecArtifactsRedactsCloudMetadataArguments(t *testing.T) {
	const cmd = "curl http://169.254.169.254/latest/meta-data/ fixture-token"
	for _, record := range []struct{ kind, fields string }{
		{"EXECVE", `argc=1 a0="` + cmd + `"`},
		{"USER_CMD", fmt.Sprintf("cmd=%x", cmd)},
		{"EXECVE", "argc=1 a0=6563686f"},
	} {
		t.Run(record.kind+"/"+record.fields[:4], func(t *testing.T) {
			event := &auditEvent{}
			event.addRecord(record.kind, record.fields)
			scope := NewSourceTracker().Scope(DimExecArtifacts, "执行痕迹")
			items := auditExecArtifacts([]*auditEvent{event}, scope)
			if len(items) != 1 {
				t.Fatalf("got %d artifacts, want one", len(items))
			}
			for _, value := range []string{items[0].Name, items[0].Detail} {
				if strings.Contains(value, "fixture-token") || strings.Contains(value, "666978747572652d746f6b656e") {
					t.Fatal("unredacted audit command")
				}
				want := "169.254.169.254"
				if strings.HasSuffix(record.fields, "6563686f") {
					want = "echo"
				}
				if !strings.Contains(value, want) {
					t.Errorf("missing %q in %q", want, value)
				}
			}
		})
	}
}

func TestAuditFileByteLimitKeepsNewestCompleteLines(t *testing.T) {
	for _, tt := range []struct {
		name, contents string
		budget         int64
		want           []string
		limited        bool
	}{
		{"inside line", strings.Repeat("x", 70<<10) + "\nnew\nnewest", 68 << 10, []string{"new\n", "newest"}, true},
		{"at boundary", "old\nnew\nnewest\n", 11, []string{"new\n", "newest\n"}, true},
		{"exact file length", "new\nnewest\n", 11, []string{"new\n", "newest\n"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.log")
			if err := os.WriteFile(path, []byte(tt.contents), 0600); err != nil {
				t.Fatal(err)
			}
			var lines []string
			n, bytes, limited, err := readAuditFile(path, tt.budget, func(line string) bool {
				lines = append(lines, line)
				return true
			})
			if err != nil || n != len(tt.want) || bytes != tt.budget || limited != tt.limited || !slices.Equal(lines, tt.want) {
				t.Fatalf("n=%d bytes=%d limited=%v err=%v lines=%q", n, bytes, limited, err, lines)
			}
		})
	}
}

func TestAuditEventLimitKeepsNewestEvents(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	var current strings.Builder
	for serial := 1; serial <= auditMaxEvents+2; serial++ {
		fmt.Fprintf(&current, "type=EXECVE msg=audit(1700000000.000:%d): argc=1 a0=\"sh\"\n", serial)
	}
	if err := os.WriteFile(path, []byte(current.String()), 0600); err != nil {
		t.Fatal(err)
	}
	rotated := fmt.Sprintf("type=EXECVE msg=audit(1699999999.000:999999): argc=1 a0=\"old\"\n"+
		"type=SYSCALL msg=audit(1700000000.000:%d): pid=5 exe=\"/bin/sh\"\n", auditMaxEvents+2)
	if err := os.WriteFile(path+".1", []byte(rotated), 0600); err != nil {
		t.Fatal(err)
	}
	tr := NewSourceTracker()
	got := readAuditEvents(dir, time.Time{}, tr.Scope(DimLogAudit, partSysLog))
	if len(got) != auditMaxEvents || got[0].serial != auditMaxEvents+2 || got[len(got)-1].serial != 3 || got[0].metadata["pid"] != "5" {
		t.Fatalf("retained %d events; expected newest serials 3 through %d with merged metadata", len(got), auditMaxEvents+2)
	}
	for _, status := range tr.List() {
		if status.Source == path && status.Status == SourceHitLimit {
			return
		}
	}
	t.Fatalf("event limit not recorded: %+v", tr.List())
}

func TestAuditFindingTimePreservesTimelineInstant(t *testing.T) {
	at := time.Date(2026, 8, 20, 3, 0, 0, 0, time.FixedZone("UTC+08", 8*60*60))
	event := &auditEvent{id: "audit(1787166000.000:1)", at: at}
	event.addRecord("EXECVE", `type=EXECVE msg=audit(1787166000.000:1): argc=2 a0="curl" a1="https://example.invalid"`)
	findings := auditLogFindings([]*auditEvent{event}, SourceScope{})
	if len(findings) != 1 || findings[0].Time != "2026-08-20T03:00:00+08:00" {
		t.Fatalf("unexpected findings: %+v", findings)
	}
	timeline := BuildTimeline(&ScanResult{EventLogs: findings})
	if len(timeline) != 1 || timeline[0].Unix != at.Unix() {
		t.Fatalf("timeline = %+v, want Unix time %d", timeline, at.Unix())
	}
}

func TestEnrichedAuditAuthenticationResult(t *testing.T) {
	for _, tt := range []struct {
		result string
		want   int
	}{
		{"failed", 1},
		{"success", 0},
		{"", 0},
	} {
		t.Run(tt.result, func(t *testing.T) {
			event := &auditEvent{at: time.Unix(1798535756, 297000000)}
			line := `type=USER_AUTH msg=audit(1798535756.297:218): pid=22502 uid=1000 msg='op=PAM:authentication acct="root" exe="/usr/bin/su" res=` +
				tt.result + "'\x1d" + `UID="ubuntu" AUID="unset"`
			event.addRecord("USER_AUTH", line)
			findings := auditLogFindings([]*auditEvent{event}, SourceScope{})
			if len(findings) != tt.want || (tt.want != 0 && findings[0].Category != "认证失败") {
				t.Fatalf("result %q produced findings: %+v", event.user["res"], findings)
			}
		})
	}
}

func TestCompressedAuditRotations(t *testing.T) {
	for _, tt := range []struct {
		ext, dependency, data string
	}{
		{".bz2", "", "QlpoOTFBWSZTWYXDsPUAABrfgAQQUGF2kgoAAUAuol4gIABQxgAJgACYYMmaj1GepA9QaeUi8tB8LpEVo3hORkYcKHwnVOUmj0sdBaoq1Ju2EWVoH+LuSKcKEhC4dh6g"},
		{".xz", "xz", "/Td6WFoAAATm1rRGAgAhARYAAAB0L+WjAQA6dHlwZT1FWEVDVkUgbXNnPWF1ZGl0KDE3MDAwMDAwMDAuMTI1OjQ0KTogYXJnYz0xIGEwPSJ0ZXN0IgoAACJGrsbO198rAAFTO5hSGwAftvN9AQAAAAAEWVo="},
		{".zst", "zstd", "KLUv/QRY2QEAdHlwZT1FWEVDVkUgbXNnPWF1ZGl0KDE3MDAwMDAwMDAuMTI1OjQ0KTogYXJnYz0xIGEwPSJ0ZXN0IgqJhp2s"},
	} {
		t.Run(tt.ext, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "audit.log.2"+tt.ext)
			data, err := base64.StdEncoding.DecodeString(tt.data)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			check := func(want SourceState) {
				t.Helper()
				tr := NewSourceTracker()
				events := readAuditEvents(dir, time.Time{}, tr.Scope(DimLogAudit, partSysLog))
				if want == SourceRead {
					if len(events) != 1 || events[0].serial != 44 || events[0].command() != "test" {
						t.Fatalf("unexpected events: %+v", events)
					}
				} else if len(events) != 0 {
					t.Fatalf("unexpected events: %+v", events)
				}
				for _, status := range tr.List() {
					if status.Source == path && status.Status == want {
						return
					}
				}
				t.Fatalf("want %q for %s; got %+v", want, path, tr.List())
			}
			if tt.dependency == "" {
				check(SourceRead)
				return
			}
			if _, err := exec.LookPath(tt.dependency); err == nil {
				check(SourceRead)
			}
			t.Setenv("PATH", t.TempDir())
			check(SourceMissingDep)
		})
	}
}

func TestAuditAccountCreationAttribution(t *testing.T) {
	dir := t.TempDir()
	data := `type=ADD_USER msg=audit(1700000000.125:44): pid=42 uid=0 auid=1000 msg='op=add-user acct="operator" exe="/usr/sbin/useradd" addr=203.0.113.9 res=success'` + "\n" +
		`type=ADD_USER msg=audit(1700000001.125:45): pid=43 uid=0 auid=1000 msg='op=add-user acct="other" exe="/usr/sbin/useradd" addr=203.0.113.9 res=failed'` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "audit.log"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	got := auditLogFindings(readAuditEvents(dir, time.Time{}, SourceScope{}), SourceScope{})
	if len(got) != 1 || got[0].Category != "新建用户" {
		t.Fatalf("unexpected findings: %+v", got)
	}
	if at, ok := parseFlexTime(got[0].Time); !ok || !at.Equal(time.Unix(1700000000, 125_000_000)) {
		t.Fatalf("audit finding lost its timestamp precision: %q", got[0].Time)
	}
	creator := accountCreator(got[0].Detail)
	if creator.auid != "1000" || creator.ip.String() != "203.0.113.9" || creator.actor != "" {
		t.Fatalf("incorrect audit attribution: %+v", creator)
	}
}

func TestAuditAddUserOperations(t *testing.T) {
	for _, tt := range []struct {
		op   string
		want bool
	}{
		{"add-user", true},
		{"adding user", true},
		{`"adding user"`, true},
		{"add-user-to-group", false},
		{"adding user to group", false},
		{"adding user to shadow group", false},
		{"", false},
	} {
		t.Run(tt.op, func(t *testing.T) {
			e := &auditEvent{at: time.Unix(1700000000, 0)}
			line := `type=ADD_USER msg=audit(1700000000.0:44): pid=42 msg='`
			if tt.op != "" {
				line += "op=" + tt.op + " "
			}
			e.addRecord("ADD_USER", line+`acct="operator" res=success'`)
			got := auditLogFindings([]*auditEvent{e}, SourceScope{})
			if (len(got) == 1 && got[0].Category == "新建用户") != tt.want {
				t.Fatalf("unexpected findings: %+v", got)
			}
		})
	}
}

func TestSortLinuxEventLogsPreservesFractionalOrder(t *testing.T) {
	for _, offset := range []string{"Z", "+08:00"} {
		whole := "2026-08-20T03:00:00" + offset
		fraction := "2026-08-20T03:00:00.125" + offset
		events := []EventLogItem{
			{Time: whole, RiskScore: 40},
			{Time: fraction, RiskScore: 40},
			{Time: "", RiskScore: 40},
			{Time: whole, RiskScore: 90},
		}
		sortLinuxEventLogs(events)
		if events[0].RiskScore != 90 || events[1].Time != fraction || events[2].Time != whole || events[3].Time != "" {
			t.Fatalf("unexpected event order: %+v", events)
		}
	}
}
