//go:build linux

package collector

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollectCloudProcEnvironment(t *testing.T) {
	root := t.TempDir()
	for _, pid := range []string{"100", "101", "102", "103"} {
		if err := os.Mkdir(filepath.Join(root, pid), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range map[string]string{
		"100/environ": "AWS_ACCESS_KEY_ID=AKIA0123456789ABCDXY\x00",
		"100/comm":    "worker\n",
		"101/environ": "HOME=/home/worker\x00",
		"102/environ": "AWS_ACCESS_KEY_ID=" + strings.Repeat("q", cloudEnvMaxBytes),
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	st := NewSourceTracker()
	WithSourceTracker(st, func() {
		got := collectCloudProcEnv(root, 10)
		if len(got) != 1 || got[0].Name != "PID 100 (worker)" || got[0].Command != "AWS_ACCESS_KEY_ID" || got[0].Category != partCloudEnv {
			t.Fatalf("wrong process items: %+v", got)
		}
		if data, _ := json.Marshal(got); strings.Contains(string(data), "AKIA0123456789ABCDXY") {
			t.Fatal("environment credential leaked")
		}
	})
	statuses := map[string]SourceState{}
	for _, s := range st.List() {
		statuses[s.Source] = s.Status
	}
	for rel, want := range map[string]SourceState{"100/environ": SourceRead, "101/environ": SourceRead, "102/environ": SourceHitLimit, "103/environ": SourceNotFound} {
		if got := statuses[filepath.Join(root, rel)]; got != want {
			t.Errorf("%s status = %s, want %s", rel, got, want)
		}
	}
	st = NewSourceTracker()
	WithSourceTracker(st, func() { collectCloudProcEnv(root, 1) })
	for _, s := range st.List() {
		if s.Source == root && s.Status == SourceHitLimit {
			return
		}
	}
	t.Fatal("missing process hit limit status")
}

func TestCloudContainerMissingRuntime(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	st := NewSourceTracker()
	WithSourceTracker(st, func() {
		if got := collectCloudContainerEnv(cloudEnvMaxHits); len(got) != 0 {
			t.Fatal("unexpected container findings")
		}
	})
	if got := st.List(); len(got) != 1 || got[0].Status != SourceMissingDep {
		t.Fatalf("unexpected runtime status: %+v", got)
	}
}

func TestCollectCloudContainerEnvironment(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "docker")
	script := `#!/bin/sh
case "$1:$6" in
ps:) [ "$2:$3" = "-aq:--no-trunc" ] || exit 1
	printf '%s\n' 111111111111 222222222222 333333333333;;
inspect:111111111111) printf '%s' '[{"Name":"/worker","Config":{"Env":["AWS_SESSION_TOKEN=SyntheticNeverReported"]}}]';;
inspect:222222222222) printf '%s' '[{"Name":"/regular","Config":{"Env":[]}}]';;
inspect:333333333333) printf '%s' 'invalid';;
esac
`
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	st := NewSourceTracker()
	WithSourceTracker(st, func() {
		got := scanCloudContainerEndpoints(SourceFor(DimPersistence, partCloudEnv), "docker", bin, []string{""}, 10)
		if len(got) != 1 || got[0].Name != "worker" || got[0].Command != "AWS_SESSION_TOKEN" {
			t.Fatalf("unexpected container findings: %+v", got)
		}
		if data, _ := json.Marshal(got); strings.Contains(string(data), "SyntheticNeverReported") {
			t.Fatal("container environment credential leaked")
		}
	})
	want := map[string]SourceState{"docker": SourceRead, "docker:111111111111": SourceRead,
		"docker:222222222222": SourceRead, "docker:333333333333": SourceNotFound}
	for _, s := range st.List() {
		if s.Status != want[s.Source] {
			t.Fatalf("unexpected source status: %+v", s)
		}
		delete(want, s.Source)
	}
	if len(want) != 0 {
		t.Fatalf("missing statuses: %v", want)
	}
}

func TestCloudContainerMultipleCRIEndpoints(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "crictl")
	script := `#!/bin/sh
endpoint=default
if [ "$1" = "--runtime-endpoint" ]; then
	endpoint=$2
	shift 2
fi
case "$endpoint:$1:$2:$3" in
default:ps:-a:-q) printf '%s\n' 111111111111;;
unix:///first.sock:ps:-a:-q) printf '%s\n' 111111111111 222222222222;;
unix:///second.sock:ps:-a:-q) printf '%s\n' 222222222222 333333333333;;
default:inspect:111111111111:|unix:///first.sock:inspect:222222222222:|unix:///second.sock:inspect:333333333333:)
	printf '%s' '{"status":{"metadata":{"name":"worker"}},"info":{"runtimeSpec":{"process":{"env":["AWS_SESSION_TOKEN=SyntheticNeverReported"]}}}}';;
*) exit 1;;
esac
`
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	st := NewSourceTracker()
	WithSourceTracker(st, func() {
		got := scanCloudContainerEndpoints(SourceFor(DimPersistence, partCloudEnv), "crictl", bin,
			[]string{"", "unix:///first.sock", "unix:///second.sock"}, 10)
		if len(got) != 3 {
			t.Fatalf("got %d distinct CRI findings; want 3", len(got))
		}
		for _, item := range got {
			if item.Name != "worker" || item.Command != "AWS_SESSION_TOKEN" {
				t.Fatal("unexpected CRI finding")
			}
		}
	})
	for _, status := range st.List() {
		if status.Status != SourceRead || status.Count != 1 {
			t.Fatalf("unexpected CRI status: %+v", status)
		}
	}
	if len(st.List()) != 6 {
		t.Fatal("missing endpoint or container source status")
	}
}
