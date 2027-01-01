//go:build linux

package forensics

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func TestLogDiscoveryConfigParsers(t *testing.T) {
	for _, test := range []struct {
		name  string
		parse func(string, string) []DiscoveredLog
		input string
		want  map[string]string
	}{
		{"auditd", parseAuditdLogConfig, "log_file = /data/old.log\nlog_file = /data/security.records # active\n", map[string]string{"/data/security.records": "auditd"}},
		{"rsyslog", parseRsyslogLogConfig, "auth,authpriv.* -/data/security\n*.info /data/other\nlocal0.* action(type=\"omfile\"\n file=\"/data/service #1\")\nif $syslogfacility-text == 'auth' then action(type=\"omfile\" file=\"/data/auth2\")\n*.info @@remote\n", map[string]string{"/data/security": "auth", "/data/other": "unknown", "/data/service #1": "unknown", "/data/auth2": "auth"}},
		{"syslog-ng", parseSyslogNGLogConfig, "destination d_file { file(\"/data/security\"); }; filter f_a { facility(auth, authpriv); }; log { filter(f_a); destination(d_file); }; destination d_text { file(\"/data/service\"); };", map[string]string{"/data/security": "auth", "/data/service": "unknown"}},
		{"logrotate", parseLogrotateLogConfig, "/data/*.log\n\"/data/with space/out\" {\n  postrotate\n  /bin/true\n  endscript\n}\n", map[string]string{"/data/*.log": "unknown", "/data/with space/out": "unknown"}},
		{"supervisor", parseSupervisorLogConfig, "logfile=/data/parent\nstdout_logfile = /data/normal\nstderr_logfile = AUTO\n", map[string]string{"/data/parent": "app", "/data/normal": "app"}},
		{"systemd", parseSystemdLogConfig, "[Service]\nStandardOutput=append:/data/stdout\nStandardError=file:/data/stderr\nStandardOutput=journal\n", map[string]string{"/data/stdout": "app", "/data/stderr": "app"}},
		{"cmdline", func(input, origin string) []DiscoveredLog {
			return parseProcessLogArgs(input, origin, "/data")
		}, "java\x00-Dlogging.file.name=/data/a log\x00-Dlogging.file.path=/data/dir\x00--log-file=/data/b\x00--logfile=/data/c\x00-logfile\x00d\x00", map[string]string{"/data/a log": "app", "/data/dir/spring.log": "app", "/data/b": "app", "/data/c": "app", "/data/d": "app"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := map[string]string{}
			for _, log := range test.parse(test.input, "fixture") {
				if log.Origin != "fixture" {
					t.Errorf("lost discovery origin: %+v", log)
				}
				if got[log.Path] != "auth" {
					got[log.Path] = log.Hint
				}
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("got %v; want %v", got, test.want)
			}
			if got := test.parse("# ignored # second marker\n", "fixture"); len(got) != 0 {
				t.Errorf("comment discovered logs: %+v", got)
			}
		})
	}
	for _, test := range []struct {
		json, root string
		bad        bool
	}{
		{"{\"data-root\":\"/data/docker\"}", "/data/docker", false},
		{"{}", "/var/lib/docker", false},
		{"{", "/var/lib/docker", true},
	} {
		root, err := parseDockerLogConfig(test.json)
		if root != test.root || (err != nil) != test.bad {
			t.Errorf("parseDockerLogConfig(%s) = %q, %v", test.json, root, err)
		}
	}
}

func discoveryFixture(t *testing.T, dir, name, body string, perm os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), perm); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLogDiscoveryExtraDirFormats(t *testing.T) {
	shared.ResetAbort()
	dir := t.TempDir()
	at := time.Now().UTC().Truncate(time.Second)
	stamp := at.Format(time.RFC3339)
	audit := fmt.Sprintf("type=USER_AUTH msg=audit(%d.125:7): msg='op=PAM:authentication acct=\"test\" res=failed'\n", at.Unix())
	sudo := "host sudo[10]: test ; COMMAND=/usr/bin/true"
	docker := fmt.Sprintf("{\"log\":%q,\"stream\":\"stderr\",\"time\":%q}\n", sudo+"\n", stamp)
	fixtures := map[string]struct{ body, format string }{
		"custom-security": {stamp + " host sshd[7]: Failed password for test from 203.0.113.7 port 100 ssh2\n", "Auth/Syslog"},
		"custom-audit":    {audit, "Auditd"},
		"docker.log":      {docker, "Docker JSON"},
		"cri.log":         {stamp + " stdout P INFO remote code\n" + stamp + " stdout F  execution\n", "CRI"},
		"application.out": {strings.Repeat(stamp+" INFO invalid credentials\n", 5), "文本日志"},
		"access":          {"203.0.113.7 - - [" + at.Format("02/Jan/2006:15:04:05 -0700") + "] \"GET /etc%2Fpasswd HTTP/1.1\" 404 0\n", "Web access"},
		"json.log":        {"{\"level\":\"info\",\"message\":\"ready\"}\n", "JSON 应用日志"},
		"empty.log":       {"", "空日志"},
	}
	tr := model.NewSourceTracker()
	src := tr.Scope(model.DimLogAudit, PartLogDiscovery)
	for name, fixture := range fixtures {
		discoveryFixture(t, dir, name, fixture.body, 0600)
	}
	bin := discoveryFixture(t, dir, "binary.log", "INFO A\x00BCD", 0600)
	unknown := discoveryFixture(t, dir, "unknown.log", "opaque records", 0600)
	denied := discoveryFixture(t, dir, "denied.log", stamp+" INFO access denied\n", 0000)
	missing := filepath.Join(dir, "missing-dir")
	empty := t.TempDir()
	logs := walkExtraLogs(dir, src)
	logs = append(logs, walkExtraLogs(missing, src)...)
	logs = append(logs, walkExtraLogs(empty, src)...)
	logs = append(logs, DiscoveredLog{Path: filepath.Join(dir, "docker.log"), Origin: "duplicate"})
	findings := collectDiscoveredLogs(logs, time.Time{}, time.Time{}, src)
	want := map[string]int{"登录失败 / 爆破": 1, "认证失败": 1, "sudo 提权命令": 1, "可疑日志特征": 2, "应用登录失败": 1}
	for _, finding := range findings {
		want[finding.Category]--
		if finding.RiskScore >= 60 {
			t.Errorf("unexpected high finding: %+v", finding)
		}
	}
	for category, remaining := range want {
		if remaining != 0 {
			t.Errorf("%s: unmatched %d, findings: %+v", category, remaining, findings)
		}
	}
	status := map[string]model.SourceStatus{}
	for _, s := range tr.List() {
		if _, exists := status[s.Source]; exists {
			t.Errorf("duplicate source: %+v", s)
		}
		status[s.Source] = s
	}
	for name, fixture := range fixtures {
		s := status[filepath.Join(dir, name)]
		if s.Status != model.SourceRead || !strings.Contains(s.Detail, fixture.format) || !strings.Contains(s.Detail, "-log-dir") {
			t.Errorf("%s: %+v", name, s)
		}
	}
	for path, state := range map[string]model.SourceState{bin: model.SourceUnsupported, unknown: model.SourceUnsupported, missing: model.SourceNotFound, empty: model.SourceRead} {
		if s := status[path]; s.Status != state {
			t.Errorf("%s: got %+v, want %s", path, s, state)
		}
	}
	if _, err := os.ReadFile(denied); os.IsPermission(err) && (status[denied].Status != model.SourceNoPermission || !strings.Contains(status[denied].Detail, "-log-dir")) {
		t.Errorf("unreadable log: %+v", status[denied])
	}
}

func TestWalkExtraLogsLimits(t *testing.T) {
	shared.ResetAbort()
	dir := t.TempDir()
	deep := filepath.Join(dir, "a", "b", "c", "d")
	if err := os.MkdirAll(deep, 0700); err != nil {
		t.Fatal(err)
	}
	discoveryFixture(t, deep, "too-deep.log", "INFO exceeded depth\n", 0600)
	allowed := discoveryFixture(t, filepath.Dir(deep), "nested.log", "INFO nested\n", 0600)
	for i := range 200 {
		discoveryFixture(t, dir, fmt.Sprintf("z-%03d.log", i), "INFO entry\n", 0600)
	}
	tr := model.NewSourceTracker()
	logs := walkExtraLogs(dir, tr.Scope(model.DimLogAudit, PartLogDiscovery))
	if len(logs) != 200 || logs[0].Path != allowed {
		t.Fatalf("did not enforce file or depth limit: count=%d", len(logs))
	}
	statuses := tr.List()
	if len(statuses) != 1 || statuses[0].Status != model.SourceHitLimit {
		t.Fatalf("directory limit not reported: %+v", statuses)
	}
}

func TestConfiguredAuditLogWithArbitraryNameAndCompressedRotation(t *testing.T) {
	dir := t.TempDir()
	stamp := time.Now().Unix()
	base := discoveryFixture(t, dir, "security.records", fmt.Sprintf("type=USER_AUTH msg=audit(%d:1): msg='op=PAM:authentication acct=\"operator\" res=failed'\n", stamp), 0600)
	rotation := base + ".1.gz"
	f, err := os.Create(rotation)
	if err != nil {
		t.Fatal(err)
	}
	w := gzip.NewWriter(f)
	fmt.Fprintf(w, "type=USER_AUTH msg=audit(%d:2): msg='op=PAM:authentication acct=\"operator\" res=failed'\n", stamp)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	tr := model.NewSourceTracker()
	src := tr.Scope(model.DimLogAudit, PartLogDiscovery)
	got := collectDiscoveredLogs(parseAuditdLogConfig("log_file="+base, "auditd.conf"), time.Time{}, time.Time{}, src)
	if len(got) != 2 {
		t.Fatalf("expected both audit events, got %+v", got)
	}
	for _, s := range tr.List() {
		if s.Status != model.SourceRead || !strings.Contains(s.Detail, "auditd.conf") {
			t.Errorf("unexpected audit status: %+v", s)
		}
	}
}

func TestLogDiscoveryLiveWritableFD(t *testing.T) {
	shared.ResetAbort()
	dir := t.TempDir()
	active := filepath.Join(dir, "writer.log")
	deleted := filepath.Join(dir, "rotated.log")
	readOnly := discoveryFixture(t, dir, "reader.log", "INFO existing\n", 0600)
	cmd := exec.Command("sh", "-c", "exec 3>>\"$1\" 4<\"$2\" 5>>\"$3\"; printf 'INFO write\\n' >&3; printf 'INFO rotated\\n' >&5; rm -- \"$3\"; echo ready; read -r hold", "sh", active, readOnly, deleted)
	hold, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		hold.Close()
		cmd.Wait()
	}()
	if ready, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || ready != "ready\n" {
		t.Fatalf("writer failed to start: %q, %v", ready, err)
	}
	tr := model.NewSourceTracker()
	src := tr.Scope(model.DimLogAudit, PartLogDiscovery)
	logs := discoverProcessLogs("/proc", os.Getpid(), src)
	got := map[string]DiscoveredLog{}
	for _, log := range logs {
		if strings.HasPrefix(log.Path, dir+string(os.PathSeparator)) {
			got[log.Path] = log
		}
	}
	if len(got) != 2 || got[active].Origin == "" || got[deleted+" (deleted)"].readPath == "" {
		t.Fatalf("expected the active and deleted logs, not the read-only log: %+v", got)
	}
	if _, seen := got[readOnly]; seen {
		t.Errorf("unexpected read-only file: %s", readOnly)
	}
	scanDiscoveredLog(got[deleted+" (deleted)"], time.Time{}, src)
	for _, s := range tr.List() {
		if s.Source == deleted+" (deleted)" && s.Status == model.SourceRead && s.Count == 1 {
			return
		}
	}
	t.Fatalf("deleted log was not read: %+v", tr.List())
}
