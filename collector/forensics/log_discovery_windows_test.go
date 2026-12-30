package forensics

import (
	"reflect"
	"testing"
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
	got := windowsServiceLogs(`logs\std.out`, `D:\external\stderr.log`, `X:\svc`, "NSSM Parameters")
	want := []DiscoveredLog{
		{Path: `X:\svc\logs\std.out`, Hint: "app", Origin: "NSSM Parameters"},
		{Path: `D:\external\stderr.log`, Hint: "app", Origin: "NSSM Parameters"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("NSSM paths: got %+v, want %+v", got, want)
	}
	if logs := windowsServiceLogs("", `\\.\NUL`, "", "fixture"); len(logs) != 0 {
		t.Errorf("unexpected paths: %+v", logs)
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
