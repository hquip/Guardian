//go:build linux

package collector

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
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

func TestContainerOverlappingSourcesKeepDistinctProbeStatuses(t *testing.T) {
	s, tr := runtimeTestScope(t)
	runtimeTestFile(t, s.root, "/proc/1/comm", "init\n", 0o644)
	s.collectContainers()
	want := map[string]map[string]SourceState{
		"/proc":                      {"容器宿主机取证": SourceRead, "Kubernetes 审计": SourceRead},
		"/etc/kubernetes/manifests":  {"服务端取证补全": SourceNotFound, "Kubernetes 审计": SourceNotFound},
		"/var/lib/docker/containers": {"服务端取证补全": SourceNotFound, "容器关联宿主持久化": SourceNotFound},
	}
	for _, status := range tr.List() {
		parts, ok := want[status.Source]
		if !ok {
			continue
		}
		if parts[status.Part] != status.Status || status.Dimension != DimPersistence {
			t.Errorf("unexpected or duplicate status: %+v", status)
		}
		delete(parts, status.Part)
	}
	for path, parts := range want {
		if len(parts) != 0 {
			t.Errorf("%s missing statuses: %v", path, parts)
		}
	}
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
	runtimeTestFile(t, s.root, "/sys/fs/cgroup/cpu/release_agent", "/var/lib/docker/overlay2/writable/diff/agent\n", 0o644)
	runtimeTestFile(t, s.root, "/sys/fs/cgroup/cpu/docker/example/notify_on_release", "1\n", 0o644)
	runtimeTestFile(t, s.root, "/var/spool/cron/crontabs/root", "0 * * * * /usr/bin/nsenter\n", 0o600)
	runtimeTestFile(t, s.root, "/root/.ssh/authorized_keys", "command=\"chroot /host\" ssh-ed25519 example\n", 0o600)
	got := append(s.collectHostContainerArtifacts(map[string]string{"writable": "container-id"}), s.collectHostContainerPersistence()...)
	if len(got) != 7 {
		t.Fatalf("host findings=%+v", got)
	}
	checkRuntimeStatus(t, tr, "/proc/2/ns", SourceRead)
	checkRuntimeStatus(t, tr, "/proc/3/cmdline", SourceRead)
	checkRuntimeStatus(t, tr, "/sys/fs/cgroup/cpu/release_agent", SourceRead)
	for _, item := range got {
		if item.Name == "cgroup release_agent" && (item.RiskScore != 85 || !strings.Contains(strings.Join(item.RiskReasons, " "), "container-id") || !strings.Contains(strings.Join(item.RiskReasons, " "), "docker/example")) {
			t.Fatalf("release agent=%+v", item)
		}
	}
}

func TestHostPersistenceMountCorrelation(t *testing.T) {
	s, tr := runtimeTestScope(t)
	runtimeTestFile(t, s.root, "/var/lib/docker/containers/id/config.v2.json", `{"Name":"/example","MountPoints":{"/ssh":{"Type":"bind","Source":"/home/alice/.ssh","Destination":"/ssh","RW":true}}}`, 0o644)
	runtimeTestFile(t, s.root, "/var/lib/docker/containers/id/hostconfig.json", `{"Binds":["/run/systemd/system:/units:rw","/home/bob:/bob:ro","/etc/cron.d/other:/cron:rw"]}`, 0o644)
	runtimeTestFile(t, s.root, "/home/alice/.ssh/authorized_keys", "ssh-ed25519 example\n", 0o600)
	runtimeTestFile(t, s.root, "/home/bob/.ssh/authorized_keys", "ssh-ed25519 example\n", 0o600)
	runtimeTestFile(t, s.root, "/run/systemd/system/local.service.d/extra.conf", "[Service]\n", 0o644)
	runtimeTestFile(t, s.root, "/usr/local/lib/systemd/system/local.service", "ExecStart=/usr/bin/docker ps\n", 0o644)
	runtimeTestFile(t, s.root, "/etc/cron.d/other-job", "0 * * * * /bin/true\n", 0o644)
	got := s.collectHostContainerPersistence()
	if len(got) != 3 {
		t.Fatalf("persistence=%+v", got)
	}
	for _, item := range got {
		if (strings.HasPrefix(item.Location, "/home/alice/") || strings.HasPrefix(item.Location, "/run/")) && !strings.Contains(strings.Join(item.RiskReasons, " "), "example") {
			t.Fatalf("mount correlation=%+v", item)
		}
	}
	checkRuntimeStatus(t, tr, "/home/bob/.ssh/authorized_keys", SourceRead)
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

func TestDockerTCPListenerOwnership(t *testing.T) {
	s, tr := runtimeTestScope(t)
	runtimeTestFile(t, s.root, "/proc/net/tcp", "0: 00000000:0947 0:0 0A 0:0 0:0 0 0 0 13\n1: 00000000:0948 0:0 0A 0:0 0:0 0 0 0 42\n", 0o644)
	for _, tt := range []struct{ pid, name, inode string }{{"5", "dockerd", "13"}, {"6", "other", "42"}} {
		runtimeTestFile(t, s.root, "/proc/"+tt.pid+"/comm", tt.name+"\n", 0o644)
		runtimeTestFile(t, s.root, "/proc/"+tt.pid+"/cmdline", "/usr/bin/"+tt.name+"\x00", 0o644)
		dir := s.path("/proc/" + tt.pid + "/fd")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("socket:["+tt.inode+"]", filepath.Join(dir, "1")); err != nil {
			t.Fatal(err)
		}
	}
	got := s.collectDockerAPI(nil)
	if len(got) != 1 || !strings.Contains(strings.Join(got[0].RiskReasons, " "), "dockerd，PID 5") {
		t.Fatalf("listeners=%+v", got)
	}
	checkRuntimeStatus(t, tr, "Docker TCP /proc/*/fd", SourceRead)
}

func TestProbeDockerPing(t *testing.T) {
	for _, tt := range []struct {
		name, version string
		status        int
		want          bool
	}{
		{"Docker", "1.49", 200, true},
		{"unrelated HTTP", "", 200, false},
		{"requires authentication", "1.49", 401, false},
		{"redirect", "1.49", 302, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/_ping" {
					w.WriteHeader(404)
					return
				}
				w.Header().Set("API-Version", tt.version)
				w.Header().Set("Location", "/_ping")
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte("OK"))
			}))
			defer server.Close()
			if got := probeDockerPing(context.Background(), server.Listener.Addr().String()); got != tt.want {
				t.Fatalf("ping=%v want %v", got, tt.want)
			}
		})
	}
}

func TestCollectDockerOverlay(t *testing.T) {
	s, tr := runtimeTestScope(t)
	runtimeTestFile(t, s.root, "/var/lib/docker/overlay2/layer/diff/root/.ssh/authorized_keys", "", 0o644)
	runtimeTestFile(t, s.root, "/var/lib/docker/overlay2/layer/diff/tmp/script", "#!/bin/sh\n", 0o644)
	runtimeTestFile(t, s.root, "/var/lib/docker/overlay2/layer/diff/tmp/plain", "sample", 0o644)
	runtimeTestFile(t, s.root, "/var/lib/docker/overlay2/image/diff/tmp/image.sh", "#!/bin/sh\n", 0o755)
	runtimeTestFile(t, s.root, "/var/lib/docker/overlay2/layer/work/.keep", "", 0o644)
	runtimeTestFile(t, s.root, "/var/lib/docker/overlay2/other/diff/tmp/other.sh", "", 0o755)
	runtimeTestFile(t, s.root, "/var/lib/docker/overlay2/other/work/.keep", "", 0o644)
	got := s.collectDockerOverlay(s.dockerOverlayMounts())
	if len(got) != 3 {
		t.Fatalf("overlay fallback findings=%+v", got)
	}
	runtimeTestFile(t, s.root, dockerOverlayMountsDir+"/container-id/mount-id", "layer\n", 0o644)
	runtimeTestFile(t, s.root, dockerOverlayMountsDir+"/invalid/mount-id", "../image\n", 0o644)
	got = s.collectDockerOverlay(s.dockerOverlayMounts())
	if len(got) != 2 {
		t.Fatalf("overlay findings=%+v", got)
	}
	for _, item := range got {
		if !strings.Contains(strings.Join(item.RiskReasons, " "), "container-id") {
			t.Fatalf("unattributed layer=%+v", item)
		}
	}
	checkRuntimeStatus(t, tr, "/var/lib/docker/overlay2/*/diff", SourceRead)
	remaining, limited := 1, false
	s.walkRuntimeDir("/var/lib/docker/overlay2/layer/diff", 8, &remaining, &limited, func(string, os.DirEntry) bool { return true })
	if remaining != 0 || !limited {
		t.Fatalf("remaining=%d, capped=%v", remaining, limited)
	}
}
