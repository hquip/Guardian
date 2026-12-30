//go:build linux

package cloud

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"guardian/collector/container"
	"guardian/collector/shared"
	"guardian/model"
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

	st := model.NewSourceTracker()
	shared.WithSourceTracker(st, func() {
		got := collectCloudProcEnv(root, 10, container.NewRuntimeAttribution())
		if len(got) != 1 || got[0].Name != "PID 100 (worker)" || got[0].Command != "AWS_ACCESS_KEY_ID" || got[0].Category != PartEnvironment {
			t.Fatalf("wrong process items: %+v", got)
		}
		if data, _ := json.Marshal(got); strings.Contains(string(data), "AKIA0123456789ABCDXY") {
			t.Fatal("environment credential leaked")
		}
	})
	statuses := map[string]model.SourceState{}
	for _, s := range st.List() {
		statuses[s.Source] = s.Status
	}
	for rel, want := range map[string]model.SourceState{"100/environ": model.SourceRead, "101/environ": model.SourceRead, "102/environ": model.SourceHitLimit, "103/environ": model.SourceNotFound} {
		if got := statuses[filepath.Join(root, rel)]; got != want {
			t.Errorf("%s status = %s, want %s", rel, got, want)
		}
	}
	st = model.NewSourceTracker()
	shared.WithSourceTracker(st, func() { collectCloudProcEnv(root, 1, container.NewRuntimeAttribution()) })
	for _, s := range st.List() {
		if s.Source == root && s.Status == model.SourceHitLimit {
			return
		}
	}
	t.Fatal("missing process hit limit status")
}

func TestCloudContainerMissingRuntime(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	st := model.NewSourceTracker()
	shared.WithSourceTracker(st, func() {
		if got := collectCloudContainerEnv(container.NewRuntimeAttribution(), cloudEnvMaxHits); len(got) != 0 {
			t.Fatal("unexpected container findings")
		}
	})
	if got := st.List(); len(got) != 1 || got[0].Status != model.SourceMissingDep {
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
	st := model.NewSourceTracker()
	shared.WithSourceTracker(st, func() {
		got := scanCloudContainerEndpoints(shared.SourceFor(model.DimPersistence, PartEnvironment), "docker", bin, []string{""}, 10, container.NewRuntimeAttribution())
		if len(got) != 1 || got[0].Name != "worker" || got[0].Command != "AWS_SESSION_TOKEN" {
			t.Fatalf("unexpected container findings: %+v", got)
		}
		if data, _ := json.Marshal(got); strings.Contains(string(data), "SyntheticNeverReported") {
			t.Fatal("container environment credential leaked")
		}
	})
	want := map[string]model.SourceState{"docker": model.SourceRead, "docker:111111111111": model.SourceRead,
		"docker:222222222222": model.SourceRead, "docker:333333333333": model.SourceNotFound}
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

func TestConfiguredCloudCRIEndpoints(t *testing.T) {
	s, _ := runtimeTestScope(t)
	for _, socket := range []string{"/env.sock", "/cfg.sock"} {
		l, err := net.Listen("unix", s.Path(socket))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
	}
	if err := os.Symlink(s.Path("/cfg.sock"), s.Path("/alias.sock")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONTAINER_RUNTIME_ENDPOINT", "unix:///env.sock")
	runtimeTestFile(t, s.Root(), "/etc/crictl.yaml", "runtime-endpoint: 'unix:///cfg.sock' # local runtime\n", 0o600)
	if got := s.configuredCloudCRIEndpoints(); !slices.Equal(got, []string{"unix:///env.sock", "unix:///cfg.sock"}) {
		t.Fatalf("configured endpoints = %v", got)
	}
	t.Setenv("CONTAINER_RUNTIME_ENDPOINT", "unix:///alias.sock")
	if got := s.configuredCloudCRIEndpoints(); !slices.Equal(got, []string{"unix:///alias.sock"}) {
		t.Fatalf("socket aliases not deduplicated: %v", got)
	}
	t.Setenv("CONTAINER_RUNTIME_ENDPOINT", "tcp://127.0.0.1:1234")
	runtimeTestFile(t, s.Root(), "/etc/crictl.yaml", "runtime-endpoint: unix:///regular-file\n", 0o600)
	runtimeTestFile(t, s.Root(), "/regular-file", "", 0o600)
	if got := s.configuredCloudCRIEndpoints(); len(got) != 0 {
		t.Fatalf("non-socket or remote endpoints discovered: %v", got)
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
	st := model.NewSourceTracker()
	shared.WithSourceTracker(st, func() {
		got := scanCloudContainerEndpoints(shared.SourceFor(model.DimPersistence, PartEnvironment), "crictl", bin,
			[]string{"", "unix:///first.sock", "unix:///second.sock"}, 10, container.NewRuntimeAttribution())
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
		if status.Status != model.SourceRead || status.Count != 1 {
			t.Fatalf("unexpected CRI status: %+v", status)
		}
	}
	if len(st.List()) != 6 {
		t.Fatal("missing endpoint or container source status")
	}
}

func TestCloudExecEnvironmentAttribution(t *testing.T) {
	root := t.TempDir()
	const id = "aabbccddeeff00112233445566778899"
	const marker = "SyntheticProcessSecretForTest"
	runtimeTestFile(t, root, "42/environ", "AWS_SESSION_TOKEN="+marker+"\x00", 0o600)
	runtimeTestFile(t, root, "42/cgroup", "0::/system.slice/docker-"+id+".scope\n", 0o644)
	runtimeTestFile(t, root, "43/environ", "HOME=/root\x00", 0o600)
	runtimeTestFile(t, root, "43/cgroup", "0::/system.slice/docker-"+id+".scope\n", 0o644)
	inv := container.NewRuntimeAttribution()
	inv.SetName(id, "exec-worker")
	got := collectCloudProcEnv(root, 10, inv)
	if len(got) != 1 || !strings.Contains(got[0].Name, "exec-worker (aabbccddeeff)") || got[0].Command != "AWS_SESSION_TOKEN" {
		t.Fatalf("process attribution: %+v", got)
	}
	if encoded, _ := json.Marshal(got); strings.Contains(string(encoded), marker) {
		t.Fatal("process credential leaked")
	}
}

func TestCloudWritableLayerCredentials(t *testing.T) {
	s, tr := runtimeTestScope(t)
	const positive = "/custom/overlay2/writable"
	const clean = "/custom/overlay2/clean"
	const marker = "SyntheticFileSecretForTest"
	for path, data := range map[string]string{
		"root/.aws/credentials":             "[default]\naws_access_key_id = " + marker + "\n",
		"opt/app/.env":                      "export AWS_SESSION_TOKEN = " + marker + "\n",
		"opt/app/.env.local":                "# AWS_SESSION_TOKEN=" + marker + "\n",
		"root/.kube/config":                 "users:\n- name: test\n  user:\n    token: " + marker + "\n",
		"root/.docker/config.json":          `{"auths":{"test":{"auth":"` + marker + `"}}}`,
		"run/secrets/aws_secret_access_key": marker + "\n",
		"var/tmp/ignored.txt":               "AWS_SESSION_TOKEN=" + marker + "\n",
	} {
		runtimeTestFile(t, s.Root(), positive+"/diff/"+path, data, 0o600)
	}
	runtimeTestFile(t, s.Root(), clean+"/diff/opt/app/.env.local", "AWS_SECRET_ACCESS_KEY=${SECRET}\n", 0o600)
	runtimeTestFile(t, s.Root(), clean+"/diff/root/.docker/config.json", `{"auths":{"test":{}},"credsStore":"foo"}`, 0o600)
	runtimeTestFile(t, s.Root(), clean+"/diff/root/.aws/credentials", strings.Repeat("x", (256<<10)+1), 0o600)
	if err := os.Symlink(s.Path(positive+"/diff/opt/app/.env"), s.Path(clean+"/diff/opt/app/.env")); err != nil {
		t.Fatal(err)
	}
	got := s.collectCloudOverlay(map[string]string{positive: "worker (abcdef012345)", clean: "clean", "/custom/overlay2/absent": ""}, 10)
	if len(got) != 5 {
		t.Fatalf("overlay credential findings: %+v", got)
	}
	for _, item := range got {
		if !strings.Contains(item.Name, "worker (abcdef012345)") || item.RiskScore != 65 {
			t.Errorf("wrong overlay credential finding: %+v", item)
		}
	}
	if encoded, _ := json.Marshal(got); strings.Contains(string(encoded), marker) {
		t.Fatal("overlay credential leaked")
	}
	checkRuntimeStatus(t, tr, clean+"/diff/root/.aws/credentials", model.SourceHitLimit)
	checkRuntimeStatus(t, tr, "/custom/overlay2/absent/diff", model.SourceNotFound)
	if got := s.collectCloudOverlay(nil, 10); len(got) != 0 {
		t.Fatalf("empty inventory yielded findings: %+v", got)
	}
}

func runtimeTestFile(t *testing.T, root, name, data string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
}

func runtimeTestScope(t *testing.T) (cloudRuntime, *model.SourceTracker) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("PATH", filepath.Join(root, "bin"))
	t.Setenv("DOCKER_CONTEXT", "")
	t.Setenv("DOCKER_HOST", "")
	tr := model.NewSourceTracker()
	var s cloudRuntime
	shared.WithSourceTracker(tr, func() {
		s = cloudRuntime{container.NewRuntimeSources(shared.SourceFor(model.DimPersistence, "服务端取证补全"), root)}
	})
	return s, tr
}

func checkRuntimeStatus(t *testing.T, tr *model.SourceTracker, name string, state model.SourceState) {
	t.Helper()
	for _, status := range tr.List() {
		if status.Source == name && status.Status == state && status.Dimension == model.DimPersistence && status.Part == "服务端取证补全" {
			return
		}
	}
	t.Errorf("%s missing status %v; got %+v", name, state, tr.List())
}
