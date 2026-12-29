//go:build linux

package collector

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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

func runtimeTestScope(t *testing.T) (runtimeSources, *SourceTracker) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("PATH", filepath.Join(root, "bin"))
	t.Setenv("DOCKER_CONTEXT", "")
	t.Setenv("DOCKER_HOST", "")
	tr := NewSourceTracker()
	var s runtimeSources
	WithSourceTracker(tr, func() {
		s = runtimeSources{src: SourceFor(DimPersistence, "服务端取证补全"), root: root}
	})
	return s, tr
}

func checkRuntimeStatus(t *testing.T, tr *SourceTracker, name string, state SourceState) {
	t.Helper()
	for _, status := range tr.List() {
		if status.Source == name && status.Status == state && status.Dimension == DimPersistence && status.Part == "服务端取证补全" {
			return
		}
	}
	t.Errorf("%s missing status %v; got %+v", name, state, tr.List())
}

func TestContainerRuntimeSourceStatuses(t *testing.T) {
	s, tr := runtimeTestScope(t)
	s.file("/missing", 4, func([]byte) (int, error) { t.Fatal("missing source parsed"); return 0, nil })
	runtimeTestFile(t, s.root, "/normal", "ok", 0o644)
	s.file("/normal", 2, func(data []byte) (int, error) {
		if string(data) != "ok" {
			t.Fatalf("data %q", data)
		}
		return 1, nil
	})
	s.file("/normal", 1, func([]byte) (int, error) { t.Fatal("bounded file parsed"); return 0, nil })
	runtimeTestFile(t, s.root, "/broken", "{", 0o644)
	var c dockerArtifact
	if s.jsonFile("/broken", &c) {
		t.Fatal("invalid JSON marked usable")
	}
	runtimeTestFile(t, s.root, "bin/runtime-fixture", "#!/bin/sh\nprintf '%s\\n' 'permission denied' >&2\nexit 1\n", 0o755)
	parse := func([]byte, bool) (int, bool, error) { t.Fatal("failed command parsed"); return 0, false, nil }
	s.command(context.Background(), "denied", "runtime-fixture", nil, parse)
	s.command(context.Background(), "not-installed", "missing-fixture", nil, parse)
	checkRuntimeStatus(t, tr, "/missing", SourceNotFound)
	checkRuntimeStatus(t, tr, "/normal", SourceRead)
	checkRuntimeStatus(t, tr, "/normal", SourceHitLimit)
	checkRuntimeStatus(t, tr, "/broken", SourceRead)
	checkRuntimeStatus(t, tr, "denied", SourceNoPermission)
	checkRuntimeStatus(t, tr, "not-installed", SourceMissingDep)
}

func TestCollectDockerRuntimeArtifacts(t *testing.T) {
	s, tr := runtimeTestScope(t)
	runtimeTestFile(t, s.root, "bin/docker", `#!/bin/sh
case "$1" in
  ps)
    [ "$2" = "-a" ] && [ "$3" = "-q" ] || exit 1
    printf '%s\n' c1
    ;;
  inspect)
    printf '%s\n' '[{"Id":"c1","Name":"/stopped","Config":{"Image":"app"},"State":{"Status":"exited"},"HostConfig":{"Privileged":true}}]'
    ;;
  events)
    printf '%s\n' '{"Type":"container","Action":"create","Actor":{"ID":"c1"}}' '{"Type":"container","Action":"exec_start: /usr/bin/nsenter","Actor":{"ID":"c1"}}'
    ;;
esac
`, 0o755)
	runtimeTestFile(t, s.root, "/var/lib/docker/containers/c1/config.v2.json", "{}", 0o644)
	runtimeTestFile(t, s.root, "/var/lib/docker/containers/c2/config.v2.json", `{"ID":"c2","Name":"/offline","State":{"Running":false},"Config":{"Image":"app"}}`, 0o644)
	runtimeTestFile(t, s.root, "/var/lib/docker/containers/c2/hostconfig.json", `{"PidMode":"host","Binds":["/var/run/docker.sock:/docker.sock"]}`, 0o644)
	out := s.collectDocker()
	if len(out) != 4 || out[0].Name != "stopped" || !strings.Contains(out[0].Command, "exited") ||
		out[1].Name != "offline" || out[1].RiskScore != 75 || out[2].Name != "Docker create" || out[3].Name != "Docker exec_start" {
		t.Fatalf("findings=%+v", out)
	}
	checkRuntimeStatus(t, tr, "docker ps -a -q", SourceRead)
	checkRuntimeStatus(t, tr, "/var/lib/docker/containers/c2/hostconfig.json", SourceRead)
	checkRuntimeStatus(t, tr, "docker events (24h)", SourceRead)
}

func TestCollectDockerOfflineWithoutCLI(t *testing.T) {
	s, tr := runtimeTestScope(t)
	const config = "/var/lib/docker/containers/offline/hostconfig.json"
	runtimeTestFile(t, s.root, config, `{"PidMode":"host"}`, 0o644)
	out := s.collectDocker()
	if len(out) != 1 || out[0].Location != config || out[0].RiskScore != 30 {
		t.Fatalf("offline findings=%+v", out)
	}
	checkRuntimeStatus(t, tr, "docker ps -a -q", SourceNotFound)
	checkRuntimeStatus(t, tr, "docker events (24h)", SourceNotFound)
	checkRuntimeStatus(t, tr, config, SourceRead)
}

func TestCollectDockerUsesConfiguredEndpoint(t *testing.T) {
	for _, env := range []string{"DOCKER_CONTEXT", "DOCKER_HOST"} {
		t.Run(env, func(t *testing.T) {
			s, tr := runtimeTestScope(t)
			var endpoint string
			if env == "DOCKER_CONTEXT" {
				endpoint = "rootless"
			} else {
				endpoint = "unix:///run/user/1000/docker.sock"
			}
			t.Setenv(env, endpoint)
			systemSocket := s.path("/var/run/docker.sock")
			if err := os.MkdirAll(filepath.Dir(systemSocket), 0o755); err != nil {
				t.Fatal(err)
			}
			l, err := net.Listen("unix", systemSocket)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			runtimeTestFile(t, s.root, "bin/docker", `#!/bin/sh
[ "$`+env+`" = "`+endpoint+`" ] || exit 1
case "$1" in
  ps) printf '%s\n' rootless-id ;;
  inspect) printf '%s\n' '[{"Id":"rootless-id","Name":"/rootless-container","HostConfig":{"Privileged":true}}]' ;;
  events) ;;
  *) exit 1 ;;
esac
`, 0o755)
			out := s.collectDocker()
			if len(out) != 2 || out[1].Name != "rootless-container" {
				t.Fatalf("findings=%+v", out)
			}
			checkRuntimeStatus(t, tr, "docker ps -a -q", SourceRead)
		})
	}
}

func TestCollectCRIRuntimeArtifacts(t *testing.T) {
	s, tr := runtimeTestScope(t)
	sock := filepath.Join(s.root, "/run/containerd/containerd.sock")
	if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := os.Chmod(sock, 0o666); err != nil {
		t.Fatal(err)
	}
	runtimeTestFile(t, s.root, "bin/crictl", `#!/bin/sh
case "$2" in
  unix:///run/containerd/containerd.sock)
    printf '%s\n' '{"containers":[]}'
    ;;
  unix:///run/crio/crio.sock)
    if [ "$3" = "ps" ]; then
      printf '%s\n' '{"containers":[{"id":"cri-example"}]}'
    else
      printf '%s\n' '{"status":{"metadata":{"name":"cri-example"},"state":"CONTAINER_EXITED"},"info":{"privileged":true}}'
    fi
    ;;
esac
`, 0o755)
	runtimeTestFile(t, s.root, "bin/ctr", `#!/bin/sh
if [ "$4" = "k8s.io" ]; then
  case "$6" in
    ls) printf '%s\n' ctr-example ;;
    info) printf '%s\n' '{"ID":"ctr-example","Spec":{"linux":{"namespaces":[]},"mounts":[{"source":"/etc","destination":"/etc-host"}]}}' ;;
  esac
fi
`, 0o755)
	got := s.collectCRI()
	if len(got) != 3 || got[0].RiskScore != 63 || got[1].Name != "cri-example" || got[2].Name != "ctr-example" {
		t.Fatalf("CRI findings=%+v", got)
	}
	checkRuntimeStatus(t, tr, "/run/containerd/containerd.sock", SourceRead)
	checkRuntimeStatus(t, tr, "/run/crio/crio.sock", SourceNotFound)
	checkRuntimeStatus(t, tr, "ctr -n default containers ls", SourceRead)
}

func TestCollectHostContainerArtifacts(t *testing.T) {
	s, tr := runtimeTestScope(t)
	for _, pid := range []string{"1", "2"} {
		ns := filepath.Join(s.root, "/proc", pid, "ns")
		if err := os.MkdirAll(ns, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("mnt:[1234]", filepath.Join(ns, "mnt")); err != nil {
			t.Fatal(err)
		}
	}
	runtimeTestFile(t, s.root, "/proc/2/cgroup", "0::/kubepods/example\n", 0o644)
	runtimeTestFile(t, s.root, "/proc/3/cmdline", "/usr/bin/dockerd\x00-H\x00tcp://0.0.0.0:2375\x00", 0o644)
	runtimeTestFile(t, s.root, "/proc/net/tcp", "0: 00000000:0947 0:0 0A 0:0 0:0 0 0 0 13\n", 0o644)
	runtimeTestFile(t, s.root, "/etc/docker/daemon.json", `{"hosts":["tcp://127.0.0.1:2376"],"tlsverify":false}`, 0o644)
	runtimeTestFile(t, s.root, "/etc/systemd/system/docker.service.d/local.conf", "[Service]\nExecStart=/usr/bin/dockerd -H tcp://[::]:2376\n", 0o644)
	runtimeTestFile(t, s.root, "/sys/fs/cgroup/cpu/release_agent", "/bin/example\n", 0o644)
	runtimeTestFile(t, s.root, "/sys/fs/cgroup/cpu/local/notify_on_release", "1\n", 0o644)
	runtimeTestFile(t, s.root, "/var/spool/cron/crontabs/root", "0 * * * * /usr/bin/nsenter\n", 0o600)
	runtimeTestFile(t, s.root, "/root/.ssh/authorized_keys", "command=\"chroot /host\" ssh-ed25519 example\n", 0o600)
	got := s.collectHostContainerArtifacts()
	if len(got) != 7 {
		t.Fatalf("host findings=%+v", got)
	}
	checkRuntimeStatus(t, tr, "/proc/2/ns", SourceRead)
	checkRuntimeStatus(t, tr, "/proc/3/cmdline", SourceRead)
	checkRuntimeStatus(t, tr, "/sys/fs/cgroup/cpu/release_agent", SourceRead)
}

func TestCollectDockerAPICombinesHostsWithTLSFlags(t *testing.T) {
	for _, tt := range []struct {
		name, unit string
		flags      []string
		wantRisk   bool
	}{
		{name: "daemon flags", flags: []string{"--tlsverify"}},
		{name: "systemd startup", unit: "--tlsverify"},
		{name: "active flags take priority", unit: "--tlsverify", flags: []string{"--tlsverify=false"}, wantRisk: true},
		{name: "unrelated daemon", flags: []string{"--tlsverify", "--config-file=/etc/docker/other.json"}, wantRisk: true},
		{name: "default unverified", wantRisk: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, tr := runtimeTestScope(t)
			runtimeTestFile(t, s.root, "/etc/docker/daemon.json", `{"hosts":["tcp://0.0.0.0:2376"]}`, 0o644)
			runtimeTestFile(t, s.root, "/proc/net/tcp", "0: 00000000:0948 0:0 0A 0:0 0:0 0 0 0 13\n", 0o644)
			if tt.unit != "" {
				runtimeTestFile(t, s.root, "/etc/systemd/system/docker.service", "[Service]\nExecStart=/usr/bin/dockerd "+tt.unit+"\n", 0o644)
			}
			var procs []dockerDaemonProcess
			if tt.flags != nil {
				procs = []dockerDaemonProcess{{source: "/proc/123/cmdline", config: dockerAPIFlags(tt.flags)}}
			}
			items := s.collectDockerAPI(procs)
			if !tt.wantRisk && len(items) != 0 ||
				tt.wantRisk && (len(items) != 1 || items[0].RiskScore != 70 || items[0].Location != "/etc/docker/daemon.json") {
				t.Fatalf("findings=%+v", items)
			}
			checkRuntimeStatus(t, tr, "/proc/net/tcp", SourceRead)
		})
	}
}

func TestCollectDockerOverlay(t *testing.T) {
	s, tr := runtimeTestScope(t)
	runtimeTestFile(t, s.root, "/var/lib/docker/overlay2/layer/diff/root/.ssh/authorized_keys", "", 0o644)
	runtimeTestFile(t, s.root, "/var/lib/docker/overlay2/layer/diff/tmp/script", "#!/bin/sh\n", 0o644)
	runtimeTestFile(t, s.root, "/var/lib/docker/overlay2/layer/diff/tmp/plain", "sample", 0o644)
	got := s.collectDockerOverlay()
	if len(got) != 2 {
		t.Fatalf("overlay findings=%+v", got)
	}
	checkRuntimeStatus(t, tr, "/var/lib/docker/overlay2/*/diff", SourceRead)
	remaining, limited := 1, false
	s.walkRuntimeDir("/var/lib/docker/overlay2/layer/diff", 8, &remaining, &limited, func(string, os.DirEntry) bool { return true })
	if remaining != 0 || !limited {
		t.Fatalf("remaining=%d, capped=%v", remaining, limited)
	}
}
