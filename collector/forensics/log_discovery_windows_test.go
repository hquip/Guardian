package forensics

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func TestWindowsDiscoveredLogCommandLine(t *testing.T) {
	line := `"C:\Program Files\Java\java.exe" "-Dlogging.file.name=D:\App Logs\app.log" -Dlogging.file.path=D:\boot --log-file="D:\App Logs\worker.out" --logfile=D:\another.log -logfile D:\legacy.log --log D:\main.log --log-level debug --log-file relative.out`
	logs := parseWindowsLogCommandLine(line, "PID=12")
	var got []string
	for _, log := range logs {
		if log.Origin != "PID=12" || log.Hint != "app" {
			t.Errorf("lost provenance: %+v", log)
		}
		got = append(got, log.Path)
	}
	want := []string{`D:\App Logs\app.log`, `D:\boot\spring.log`, `D:\App Logs\worker.out`, `D:\another.log`, `D:\legacy.log`, `D:\main.log`}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestWindowsRegistryLogPaths(t *testing.T) {
	t.Setenv("SystemRoot", `C:\Windows`)
	t.Setenv("GuardianLogRoot", `D:\Event Files`)
	for _, test := range []struct {
		path, want string
	}{
		{`%GuardianLogRoot%\custom.evtx`, `D:\Event Files\custom.evtx`},
		{`\SystemRoot\System32\winevt\Logs\Security.evtx`, ""},
		{`C:\WINDOWS\SYSTEM32\WINEVT\LOGS\System.evtx`, ""},
		{`C:\Windows\System32\winevt\Logs\Custom.evtx`, `C:\Windows\System32\winevt\Logs\Custom.evtx`},
		{`\\?\D:\event files\Custom.evtx`, `D:\event files\Custom.evtx`},
		{`D:\old.evt`, ""},
		{"", ""},
	} {
		got, ok := windowsRegisteredEventLog(test.path, "fixture", windowsSystemRoot())
		if got.Path != test.want || ok != (test.want != "") || (ok && got.Origin != "fixture") {
			t.Errorf("%q: got %+v (%v), want %q", test.path, got, ok, test.want)
		}
	}
	got := windowsServiceLogs(`logs\std.out`, `D:\external\stderr.log`, `X:\svc`, "NSSM Parameters", os.Stat)
	want := []DiscoveredLog{
		{Path: `C:\Windows\System32\logs\std.out`, Hint: "app", Origin: "NSSM Parameters"},
		{Path: `D:\external\stderr.log`, Hint: "app", Origin: "NSSM Parameters"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("NSSM paths: got %+v, want %+v", got, want)
	}
	if logs := windowsServiceLogs("", `\\.\NUL`, "", "fixture", os.Stat); len(logs) != 0 {
		t.Errorf("unexpected paths: %+v", logs)
	}
}

func TestWindowsNSSMRelativeLogPaths(t *testing.T) {
	root, app := t.TempDir(), t.TempDir()
	t.Setenv("SystemRoot", root)
	system := filepath.Join(root, "System32")
	if err := os.Mkdir(system, 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(system, "both.out"),
		filepath.Join(app, "both.out"),
		filepath.Join(app, "fallback.err"),
	} {
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ value, app, want string }{
		{"both.out", app, filepath.Join(system, "both.out")},
		{"fallback.err", app, filepath.Join(app, "fallback.err")},
		{"fallback.err", "", filepath.Join(system, "fallback.err")},
		{"missing.out", app, filepath.Join(system, "missing.out")},
	} {
		logs := windowsServiceLogs("", tc.value, tc.app, "NSSM Parameters", os.Stat)
		if len(logs) != 1 || logs[0].Path != tc.want {
			t.Errorf("%q: got %+v, want %q", tc.value, logs, tc.want)
		}
	}
	t.Setenv("SystemRoot", "")
	logs := windowsServiceLogs("default.out", "", "", "NSSM Parameters", os.Stat)
	if len(logs) != 1 || logs[0].Path != `C:\Windows\System32\default.out` {
		t.Errorf("default SystemRoot: got %+v", logs)
	}
}

func TestWindowsNSSMKeepsDeniedFallback(t *testing.T) {
	t.Setenv("SystemRoot", "C:\\Windows")
	const primary = "C:\\Windows\\System32\\worker.out"
	const fallback = "D:\\service\\worker.out"
	logs := windowsServiceLogs("worker.out", "", "D:\\service", "NSSM Parameters", func(path string) (os.FileInfo, error) {
		switch path {
		case primary:
			return nil, &os.PathError{Op: "stat", Path: path, Err: os.ErrNotExist}
		case fallback:
			return nil, &os.PathError{Op: "stat", Path: path, Err: os.ErrPermission}
		default:
			t.Fatalf("unexpected stat path: %q", path)
			return nil, nil
		}
	})
	if len(logs) != 1 || logs[0].Path != fallback {
		t.Errorf("denied fallback was dropped: %+v", logs)
	}
}

func TestWindowsDockerDataRoot(t *testing.T) {
	const fallback = `C:\ProgramData\docker`
	for _, test := range []struct {
		config, want string
		invalid      bool
	}{
		{`{"data-root":"D:\\Docker Data"}`, `D:\Docker Data`, false},
		{"{}", fallback, false},
		{"{", fallback, true},
	} {
		got, err := parseWindowsDockerRoot([]byte(test.config), fallback)
		if got != test.want || (err != nil) != test.invalid {
			t.Errorf("%s: got %q (%v), want %q", test.config, got, err, test.want)
		}
	}
}

func TestWindowsLogPathRejectsRemotePaths(t *testing.T) {
	t.Setenv("GuardianRemote", `\\example.invalid\logs`)
	for _, path := range []string{
		`\\example.invalid\logs\app.log`,
		`//example.invalid/logs/app.log`,
		`\??\UNC\example.invalid\logs\app.log`,
		`\\?\UNC\example.invalid\logs\app.log`,
		`%GuardianRemote%\app.log`,
	} {
		if got := windowsLogPath(path, `C:\local`); got != "" {
			t.Errorf("accepted remote path %q as %q", path, got)
		}
	}
	if got := windowsLogPath("app.log", `\\example.invalid\logs`); got != "" {
		t.Errorf("accepted remote base: %q", got)
	}
	if got := windowsLogPath(`\\?\D:\App Logs\app.log`, ""); got != `D:\App Logs\app.log` {
		t.Errorf("local extended path rejected: %q", got)
	}
}

func TestDiscoveredWindowsEventQuery(t *testing.T) {
	script := discoveredWindowsEventScript(time.Time{}, 500)
	first, _, _ := strings.Cut(script, "$r=ReadSource")
	if !strings.HasPrefix(first, "$path=$env:"+discoveredEVTXPathEnv+"\n") ||
		!strings.Contains(script, "Get-WinEvent -FilterHashtable $filter -MaxEvents ($max+1)") ||
		strings.Contains(first, "StartTime") {
		t.Fatalf("unexpected query: %s", script)
	}
	want := "104,1102,4104,4624,4625,4648,4656,4662,4663,4672,4688,4697,4698,4699,4702,4719,4720,4722,4723,4724,4725,4726,4728,4732,4738,4742,4756,4765,4766,5136,5140,5145,7045"
	selector := regexp.MustCompile(`@\{Path=\$path; Id=@\(([^)]+)\)([^}]*)\}`)
	for _, cutoff := range []time.Time{{}, time.Unix(12345, 0)} {
		script := discoveredWindowsEventScript(cutoff, 500)
		var ids []string
		for _, match := range selector.FindAllStringSubmatch(script, -1) {
			chunk := strings.Split(match[1], ",")
			if len(chunk) > 12 {
				t.Errorf("selector has %d IDs: %s", len(chunk), match[0])
			}
			ids = append(ids, chunk...)
			wantTime := ""
			if !cutoff.IsZero() {
				wantTime = "; StartTime=[DateTimeOffset]::FromUnixTimeSeconds(12345).LocalDateTime"
			}
			if match[2] != wantTime {
				t.Errorf("selector time filter: %q, want %q", match[2], wantTime)
			}
		}
		if got := strings.Join(ids, ","); got != want {
			t.Errorf("event ID filters: %q, want %q", got, want)
		}
	}
	if !strings.Contains(script, "foreach($filter in $filters)") ||
		!strings.Contains(script, "Sort-Object TimeCreated,RecordId -Descending | Select-Object -First ($max+1)") {
		t.Error("missing selector loop or global newest-first cap")
	}
}

func TestDiscoveredWindowsEvent104Provider(t *testing.T) {
	for _, tc := range []struct {
		channel, provider string
		want              bool
	}{
		{"Microsoft-Windows-TaskScheduler/Operational", "Microsoft-Windows-TaskScheduler", false},
		{"", "", false},
		{"Custom", "microsoft-windows-eventlog", true},
		{"System", "", true},
	} {
		event := discoveredWindowsEvent{rawWinEvent: rawWinEvent{ID: 104, Channel: tc.channel}, ProviderName: tc.provider}
		if _, got := event.auditEvent(); got != tc.want {
			t.Errorf("%q/%q: got %v, want %v", tc.channel, tc.provider, got, tc.want)
		}
	}
}

func TestDiscoveredWindowsEventQueryFailureStatus(t *testing.T) {
	for _, tc := range []struct {
		state, detail string
		count         int
		want          model.SourceState
	}{
		{"unavailable", "InvalidQuery,Microsoft.PowerShell.Commands.GetWinEventCommand", 0, model.SourceUnavailable},
		{"unavailable", "EventLogInvalidData", 1, model.SourceUnavailable},
		{"denied", "UnauthorizedAccess", 0, model.SourceNoPermission},
		{"read", "", 0, model.SourceRead},
	} {
		src := model.NewSourceTracker().Scope(model.DimLogAudit, PartLogDiscovery)
		recordDiscoveredWindowsEventSource(src, shared.WinSourceResult[discoveredWindowsEvent]{
			Source: "custom.evtx", State: tc.state, Detail: tc.detail, Rows: make([]discoveredWindowsEvent, tc.count),
		})
		got := src.RecordedSources()
		if len(got) != 1 || got[0].Status != tc.want || got[0].Count != tc.count || got[0].Detail != tc.detail {
			t.Errorf("%s: got %+v, want %s (%d; %s)", tc.state, got, tc.want, tc.count, tc.detail)
		}
	}
}

func TestDiscoveredWindowsScriptBlockMetadata(t *testing.T) {
	var event discoveredWindowsEvent
	data := `{"id":4104,"channel":"Microsoft-Windows-PowerShell/Operational","data":{"ScriptBlockText":"Get-Date"},"ScriptTextLength":5600,"Level":3,"LevelDisplayName":"Localized"}`
	if err := json.Unmarshal([]byte(data), &event); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		level   int
		display string
		want    int
	}{{3, "Localized", 3}, {0, "Warning", 3}, {5, "Verbose", 5}} {
		event.Level, event.LevelDisplayName = tc.level, tc.display
		row, ok := event.auditEvent()
		if !ok || row.Data[psFieldTextLen] != "5600" || row.Data[psFieldLevel] != strconv.Itoa(tc.want) || row.Data[psFieldScriptText] != "Get-Date" {
			t.Errorf("lost script metadata: %+v", row)
		}
	}
}
