//go:build linux

package collector

import (
	"compress/gzip"
	"os"
	"path/filepath"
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
