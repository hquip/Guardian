//go:build linux

package container

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"guardian/collector/shared"
	"guardian/model"
)

func TestResolveStockSystemdReleaseAgent(t *testing.T) {
	const usrAgent = "/usr/lib/systemd/systemd-cgroups-agent"
	const libAgent = "/lib/systemd/systemd-cgroups-agent"
	s, _ := runtimeTestScope(t)
	if got := resolveStockSystemdReleaseAgent("systemd", libAgent, s.Path); got != "" {
		t.Fatalf("missing agent resolved to %q", got)
	}
	for _, path := range []string{usrAgent, libAgent} {
		runtimeTestFile(t, s.root, path, "fixture", 0755)
		if got := resolveStockSystemdReleaseAgent("systemd", path, s.Path); got != s.Path(path) {
			t.Errorf("standalone path %s resolved to %q", path, got)
		}
	}
	if got := resolveStockSystemdReleaseAgent("cpu", libAgent, s.Path); got != "" {
		t.Errorf("non-systemd hierarchy resolved to %q", got)
	}
	if got := resolveStockSystemdReleaseAgent("systemd", "/opt/systemd-cgroups-agent", s.Path); got != "" {
		t.Errorf("non-stock path resolved to %q", got)
	}
	alias, _ := runtimeTestScope(t)
	runtimeTestFile(t, alias.root, usrAgent, "fixture", 0755)
	if err := os.Symlink("usr/lib", alias.Path("/lib")); err != nil {
		t.Fatal(err)
	}
	if got := resolveStockSystemdReleaseAgent("systemd", libAgent, alias.Path); got != alias.Path(usrAgent) {
		t.Errorf("merged /usr path resolved to %q", got)
	}
	if err := os.Remove(s.Path(libAgent)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(s.Path(usrAgent), s.Path(libAgent)); err != nil {
		t.Fatal(err)
	}
	if got := resolveStockSystemdReleaseAgent("systemd", libAgent, s.Path); got != "" {
		t.Errorf("agent replaced by symlink resolved to %q", got)
	}
}

func TestVerifiedReleaseAgent(t *testing.T) {
	for _, tt := range []struct {
		name string
		mode os.FileMode
		uid  uint32
		pkg  shared.PkgFileStatus
		want bool
	}{
		{"stock", 0755, 0, shared.PkgVerified, true},
		{"modified binary", 0755, 0, shared.PkgModified, false},
		{"unowned binary", 0755, 0, shared.PkgUnowned, false},
		{"unverified binary", 0755, 0, shared.PkgUnknown, false},
		{"writable", 0775, 0, shared.PkgVerified, false},
		{"non-root owner", 0755, 1000, shared.PkgVerified, false},
		{"setuid", 0755 | os.ModeSetuid, 0, shared.PkgVerified, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := verifiedReleaseAgent(tt.mode, tt.uid, 0, func() shared.PkgFileStatus { return tt.pkg }); got != tt.want {
				t.Errorf("verified release agent = %v, want %v", got, tt.want)
			}
		})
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

func runtimeTestScope(t *testing.T) (RuntimeSources, *model.SourceTracker) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("PATH", filepath.Join(root, "bin"))
	t.Setenv("DOCKER_CONTEXT", "")
	t.Setenv("DOCKER_HOST", "")
	tr := model.NewSourceTracker()
	var s RuntimeSources
	shared.WithSourceTracker(tr, func() {
		s = RuntimeSources{src: shared.SourceFor(model.DimPersistence, "服务端取证补全"), root: root}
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

func TestContainerOverlappingSourcesKeepDistinctProbeStatuses(t *testing.T) {
	s, tr := runtimeTestScope(t)
	runtimeTestFile(t, s.root, "/proc/1/comm", "init\n", 0o644)
	s.collectContainers()
	want := map[string]map[string]model.SourceState{
		"/proc":                      {"容器宿主机取证": model.SourceRead, "Kubernetes 审计": model.SourceRead},
		"/etc/kubernetes/manifests":  {"服务端取证补全": model.SourceNotFound, "Kubernetes 审计": model.SourceNotFound},
		"/var/lib/docker/containers": {"服务端取证补全": model.SourceNotFound, "容器关联宿主持久化": model.SourceNotFound},
	}
	for _, status := range tr.List() {
		parts, ok := want[status.Source]
		if !ok {
			continue
		}
		if parts[status.Part] != status.Status || status.Dimension != model.DimPersistence {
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
	s.File("/missing", 4, func([]byte) (int, error) { t.Fatal("missing source parsed"); return 0, nil })
	runtimeTestFile(t, s.root, "/normal", "ok", 0o644)
	s.File("/normal", 2, func(data []byte) (int, error) {
		if string(data) != "ok" {
			t.Fatalf("data %q", data)
		}
		return 1, nil
	})
	s.File("/normal", 1, func([]byte) (int, error) { t.Fatal("bounded file parsed"); return 0, nil })
	runtimeTestFile(t, s.root, "/broken", "{", 0o644)
	var c dockerArtifact
	if s.jsonFile("/broken", &c) {
		t.Fatal("invalid JSON marked usable")
	}
	runtimeTestFile(t, s.root, "bin/runtime-fixture", "#!/bin/sh\nprintf '%s\\n' 'permission denied' >&2\nexit 1\n", 0o755)
	parse := func([]byte, bool) (int, bool, error) { t.Fatal("failed command parsed"); return 0, false, nil }
	s.command(context.Background(), "denied", "runtime-fixture", nil, parse)
	s.command(context.Background(), "not-installed", "missing-fixture", nil, parse)
	checkRuntimeStatus(t, tr, "/missing", model.SourceNotFound)
	checkRuntimeStatus(t, tr, "/normal", model.SourceRead)
	checkRuntimeStatus(t, tr, "/normal", model.SourceHitLimit)
	checkRuntimeStatus(t, tr, "/broken", model.SourceRead)
	checkRuntimeStatus(t, tr, "denied", model.SourceNoPermission)
	checkRuntimeStatus(t, tr, "not-installed", model.SourceMissingDep)
}

func TestCollectDockerRuntimeArtifacts(t *testing.T) {
	s, tr := runtimeTestScope(t)
	runtimeTestFile(t, s.root, "bin/docker", `#!/bin/sh
if [ "$1" = "context" ]; then
  printf '%s\n' unix:///run/docker.sock
  exit
fi
[ "$1:$2" = "--host:unix:///run/docker.sock" ] || exit 1
shift 2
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
	out := s.collectDockerRuntime(nil, true)
	if len(out) != 4 || out[0].Name != "stopped" || !strings.Contains(out[0].Command, "exited") ||
		out[1].Name != "offline" || out[1].RiskScore != 75 || out[2].Name != "Docker create" || out[3].Name != "Docker exec_start" {
		t.Fatalf("findings=%+v", out)
	}
	checkRuntimeStatus(t, tr, "docker ps -a -q", model.SourceRead)
	checkRuntimeStatus(t, tr, "/var/lib/docker/containers/c2/hostconfig.json", model.SourceRead)
	checkRuntimeStatus(t, tr, "docker events (24h)", model.SourceRead)
}

func TestCollectDockerOfflineWithoutCLI(t *testing.T) {
	s, tr := runtimeTestScope(t)
	const config = "/var/lib/docker/containers/offline/hostconfig.json"
	runtimeTestFile(t, s.root, config, `{"PidMode":"host"}`, 0o644)
	out := s.collectDockerRuntime(nil, true)
	if len(out) != 1 || out[0].Location != config || out[0].RiskScore != 30 {
		t.Fatalf("offline findings=%+v", out)
	}
	checkRuntimeStatus(t, tr, "docker ps -a -q", model.SourceNotFound)
	checkRuntimeStatus(t, tr, "docker events (24h)", model.SourceNotFound)
	checkRuntimeStatus(t, tr, config, model.SourceRead)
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
			systemSocket := s.Path("/var/run/docker.sock")
			if err := os.MkdirAll(filepath.Dir(systemSocket), 0o755); err != nil {
				t.Fatal(err)
			}
			l, err := net.Listen("unix", systemSocket)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			runtimeTestFile(t, s.root, "bin/docker", `#!/bin/sh
if [ "$1" = "context" ]; then
  [ "$`+env+`" = "`+endpoint+`" ] || exit 1
  printf '%s\n' unix:///run/user/1000/docker.sock
  exit
fi
[ "$1:$2" = "--host:unix:///run/user/1000/docker.sock" ] || exit 1
shift 2
case "$1" in
  ps) printf '%s\n' rootless-id ;;
  inspect) printf '%s\n' '[{"Id":"rootless-id","Name":"/rootless-container","HostConfig":{"Privileged":true}}]' ;;
  events) ;;
  *) exit 1 ;;
esac
`, 0o755)
			out := s.collectDockerRuntime(nil, true)
			if len(out) != 2 || out[1].Name != "rootless-container" {
				t.Fatalf("findings=%+v", out)
			}
			checkRuntimeStatus(t, tr, "docker ps -a -q", model.SourceRead)
		})
	}
}

func TestDockerLocalEndpointSelection(t *testing.T) {
	s, _ := runtimeTestScope(t)
	for _, endpoint := range []string{"ssh://remote", "tcp://127.0.0.1:2376", "unix://remote/socket", ""} {
		if IsLocalUnixEndpoint(endpoint) {
			t.Errorf("unsafe endpoint accepted: %q", endpoint)
		}
	}
	runtimeTestFile(t, s.root, "bin/docker", "#!/bin/sh\nprintf '%s\\n' unix:///run/docker.sock\n", 0o755)
	rootless := filepath.Join("/run/user", strconv.Itoa(os.Getuid()), "docker.sock")
	path := s.Path(rootless)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	socket, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	if got := s.LocalDockerHost(context.Background()); got != "unix://"+rootless {
		t.Fatalf("local rootless endpoint=%q", got)
	}
	t.Setenv("DOCKER_HOST", "ssh://unreachable.invalid")
	if got := s.LocalDockerHost(context.Background()); got != "" {
		t.Fatalf("remote endpoint selected: %q", got)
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
	got := s.collectCRI(nil)
	if len(got) != 3 || got[0].RiskScore != 63 || got[1].Name != "cri-example" || got[2].Name != "ctr-example" {
		t.Fatalf("CRI findings=%+v", got)
	}
	checkRuntimeStatus(t, tr, "/run/containerd/containerd.sock", model.SourceRead)
	checkRuntimeStatus(t, tr, "/run/crio/crio.sock", model.SourceNotFound)
	checkRuntimeStatus(t, tr, "ctr -n default containers ls", model.SourceRead)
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
	inv := NewRuntimeAttribution()
	inv.layers["/var/lib/docker/overlay2/writable"] = "container-id"
	got := append(s.collectHostContainerArtifacts(inv), s.collectHostContainerPersistence(inv)...)
	if len(got) != 7 {
		t.Fatalf("host findings=%+v", got)
	}
	checkRuntimeStatus(t, tr, "/proc/2/ns", model.SourceRead)
	checkRuntimeStatus(t, tr, "/proc/3/cmdline", model.SourceRead)
	checkRuntimeStatus(t, tr, "/sys/fs/cgroup/cpu/release_agent", model.SourceRead)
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
	inv := NewRuntimeAttribution()
	inv.addOfflineDockerMounts(s)
	inv.finalizeMounts(s.src)
	got := s.collectHostContainerPersistence(inv)
	if len(got) != 3 {
		t.Fatalf("persistence=%+v", got)
	}
	for _, item := range got {
		if (strings.HasPrefix(item.Location, "/home/alice/") || strings.HasPrefix(item.Location, "/run/")) && !strings.Contains(strings.Join(item.RiskReasons, " "), "example") {
			t.Fatalf("mount correlation=%+v", item)
		}
	}
	checkRuntimeStatus(t, tr, "/home/bob/.ssh/authorized_keys", model.SourceRead)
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
			checkRuntimeStatus(t, tr, "/proc/net/tcp", model.SourceRead)
		})
	}
}

func TestDockerTCPListenerOwnership(t *testing.T) {
	s, tr := runtimeTestScope(t)
	runtimeTestFile(t, s.root, "/proc/net/tcp", "0: 00000000:0947 0:0 0A 0:0 0:0 0 0 0 13\n1: 00000000:0948 0:0 0A 0:0 0:0 0 0 0 42\n", 0o644)
	for _, tt := range []struct{ pid, name, inode string }{{"5", "dockerd", "13"}, {"6", "other", "42"}} {
		runtimeTestFile(t, s.root, "/proc/"+tt.pid+"/comm", tt.name+"\n", 0o644)
		runtimeTestFile(t, s.root, "/proc/"+tt.pid+"/cmdline", "/usr/bin/"+tt.name+"\x00", 0o644)
		dir := s.Path("/proc/" + tt.pid + "/fd")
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
	checkRuntimeStatus(t, tr, "Docker TCP /proc/*/fd", model.SourceRead)
}

func TestProbeDockerPing(t *testing.T) {
	for _, tt := range []struct {
		name, version string
		status        int
		want          dockerPingResult
	}{
		{"Docker", "1.49", 200, dockerPingHTTP},
		{"unrelated HTTP", "", 200, dockerPingNone},
		{"requires authentication", "1.49", 401, dockerPingNone},
		{"redirect", "1.49", 302, dockerPingNone},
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

func TestProbeDockerTLS(t *testing.T) {
	for _, tt := range []struct {
		name       string
		clients    tls.ClientAuthType
		maxVersion uint16
		want       dockerPingResult
	}{
		{"TLS with no client verification", tls.NoClientCert, 0, dockerPingTLS},
		{"TLS with optional client certificates", tls.RequestClientCert, 0, dockerPingTLS},
		{"TLS 1.3 mTLS", tls.RequireAnyClientCert, tls.VersionTLS13, dockerPingMTLS},
		{"TLS 1.2 mTLS", tls.RequireAnyClientCert, tls.VersionTLS12, dockerPingMTLS},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("API-Version", "1.49")
				_, _ = io.WriteString(w, "OK")
			}))
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.TLS = &tls.Config{ClientAuth: tt.clients, MaxVersion: tt.maxVersion}
			server.StartTLS()
			defer server.Close()
			if got := probeDockerPing(context.Background(), server.Listener.Addr().String()); got != tt.want {
				t.Fatalf("probe=%v want %v", got, tt.want)
			}
		})
	}
	for _, address := range []string{"example.invalid:1234", "192.0.2.1:1234", "invalid"} {
		if got := probeDockerPing(context.Background(), address); got != dockerPingNone {
			t.Errorf("nonlocal probe %q = %s", address, got)
		}
	}
	for address, want := range map[string]int{"127.0.0.1:32376": 30, "0.0.0.0:32376": 80, "[::]:32376": 80} {
		r := dockerPingRisk(address, dockerPingTLS)
		if r.Score != want || !strings.Contains(strings.Join(r.Reasons, " "), "无需 TLS 客户端证书") {
			t.Errorf("TLS risk for %q: %+v", address, r)
		}
		if r := dockerPingRisk(address, dockerPingMTLS); r.Score != 0 || len(r.Reasons) != 0 {
			t.Errorf("mTLS risk for %q: %+v", address, r)
		}
	}
}

func TestDockerCustomListenerOwnership(t *testing.T) {
	s, tr := runtimeTestScope(t)
	runtimeTestFile(t, s.root, "/custom/daemon.json", `{"hosts":["tcp://127.0.0.1:32376"]}`, 0o600)
	runtimeTestFile(t, s.root, "/proc/net/tcp", "0: 0100007F:7E78 0:0 0A 0:0 0:0 0 0 0 13\n1: 0100007F:7E79 0:0 0A 0:0 0:0 0 0 0 14\n", 0o644)
	runtimeTestFile(t, s.root, "/proc/5/comm", "dockerd\n", 0o644)
	runtimeTestFile(t, s.root, "/proc/5/cmdline", "/usr/bin/dockerd\x00", 0o644)
	fd := s.Path("/proc/5/fd")
	if err := os.Mkdir(fd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[13]", filepath.Join(fd, "1")); err != nil {
		t.Fatal(err)
	}
	procs := []dockerDaemonProcess{{source: "/proc/5/cmdline", config: dockerAPIFlags([]string{"--config-file=/custom/daemon.json"})}}
	got := s.collectDockerAPI(procs)
	if len(got) != 1 || got[0].Command != "127.0.0.1:32376" || !strings.Contains(strings.Join(got[0].RiskReasons, " "), "dockerd，PID 5") {
		t.Fatalf("custom listener findings: %+v", got)
	}
	checkRuntimeStatus(t, tr, "/custom/daemon.json", model.SourceRead)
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
	inv := NewRuntimeAttribution()
	s.completeDockerAttribution(inv)
	got := s.collectDockerOverlay(inv.layers)
	if len(got) != 3 {
		t.Fatalf("overlay fallback findings=%+v", got)
	}
	runtimeTestFile(t, s.root, dockerOverlayMountsDir+"/container-id/mount-id", "layer\n", 0o644)
	runtimeTestFile(t, s.root, dockerOverlayMountsDir+"/invalid/mount-id", "../image\n", 0o644)
	inv = NewRuntimeAttribution()
	s.completeDockerAttribution(inv)
	got = s.collectDockerOverlay(inv.layers)
	if len(got) != 2 {
		t.Fatalf("overlay findings=%+v", got)
	}
	for _, item := range got {
		if !strings.Contains(strings.Join(item.RiskReasons, " "), "container-id") {
			t.Fatalf("unattributed layer=%+v", item)
		}
	}
	checkRuntimeStatus(t, tr, "/var/lib/docker/overlay2/*/diff", model.SourceRead)
	remaining, limited := 1, false
	s.WalkDir("/var/lib/docker/overlay2/layer/diff", 8, &remaining, &limited, func(string, os.DirEntry) bool { return true })
	if remaining != 0 || !limited {
		t.Fatalf("remaining=%d, capped=%v", remaining, limited)
	}
}

func TestOverlayAttributionSources(t *testing.T) {
	s, tr := runtimeTestScope(t)
	const root = "/home/fixture/.local/share/docker"
	const id = "0123456789abcdef"
	const offline = "222222222222abcdef"
	const process = "333333333333abcdef"
	t.Setenv("DOCKER_HOST", "unix:///run/user/1000/docker.sock")
	runtimeTestFile(t, s.root, "bin/docker", `#!/bin/sh
[ "$1:$2" = "--host:unix:///run/user/1000/docker.sock" ] || exit 1
shift 2
case "$1" in
  info) printf '%s\n' '`+root+`' ;;
  ps) printf '%s\n' '`+id+`' ;;
  inspect) printf '%s\n' '[{"Id":"`+id+`","Name":"/inspect-name","GraphDriver":{"Data":{"UpperDir":"`+root+`/overlay2/inspect-layer/diff"}}}]' ;;
esac
`, 0o755)
	const relative = "/diff/tmp/marker.sh"
	for _, layer := range []string{"inspect-layer", "offline-layer", "proc-layer"} {
		runtimeTestFile(t, s.root, root+"/overlay2/"+layer+relative, "# marker", 0o700)
	}
	runtimeTestFile(t, s.root, root+"/containers/"+offline+"/config.v2.json", `{"Name":"/offline-name"}`, 0o644)
	runtimeTestFile(t, s.root, root+"/image/overlay2/layerdb/mounts/"+offline+"/mount-id", "offline-layer\n", 0o644)
	runtimeTestFile(t, s.root, "/proc/42/cgroup", "0::/docker/"+process+"\n", 0o644)
	runtimeTestFile(t, s.root, "/proc/42/mountinfo", "11 1 0:4 / / rw - overlay overlay rw,upperdir="+root+"/overlay2/proc-layer/diff\n", 0o644)
	runtimeTestFile(t, s.root, "/proc/43/cgroup", "0::/docker/"+process+"\n", 0o644)
	inv := NewRuntimeAttribution()
	s.collectDockerRuntime(inv, false)
	s.completeDockerAttribution(inv)
	got := s.collectDockerOverlay(inv.layers)
	want := map[string]string{"inspect-layer": "inspect-name (0123456789ab)", "offline-layer": "offline-name (222222222222)", "proc-layer": process}
	if len(got) != len(want) {
		t.Fatalf("overlay findings: %+v", got)
	}
	for _, item := range got {
		layer := filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(item.Location))))
		if owner := want[layer]; owner == "" || !strings.Contains(strings.Join(item.RiskReasons, " "), owner) {
			t.Errorf("overlay attribution for %q: %+v", layer, item)
		}
	}
	checkRuntimeStatus(t, tr, "/proc/43/mountinfo", model.SourceNotFound)
}

func TestDockerAttributionOmitsAccessKeyShapedName(t *testing.T) {
	s, _ := runtimeTestScope(t)
	inv := NewRuntimeAttribution()
	const name = "AKIA0123456789ABCDXY"
	const id = "0123456789abcdef"
	c := dockerArtifact{ID: id, Name: "/" + name}
	c.GraphDriver.Data.UpperDir = "/var/lib/docker/overlay2/online/diff"
	inv.addDocker(c)
	if inv.names[id] != "" || inv.layers["/var/lib/docker/overlay2/online"] != id {
		t.Fatal("inspect attribution exposed the access-key-shaped name")
	}

	const offline = "abcdef0123456789"
	runtimeTestFile(t, s.root, dockerOverlayMountsDir+"/"+offline+"/mount-id", "offline\n", 0o644)
	runtimeTestFile(t, s.root, "/var/lib/docker/containers/"+offline+"/config.v2.json", `{"Name":"/`+name+`"}`, 0o644)
	s.completeDockerAttribution(inv)
	if inv.names[offline] != "" || inv.layers["/var/lib/docker/overlay2/offline"] != offline {
		t.Fatal("offline attribution exposed the access-key-shaped name")
	}
}

func TestReleaseAgentAndPersistenceRuntimeEvidence(t *testing.T) {
	s, _ := runtimeTestScope(t)
	const docker = "0123456789abcdef"
	const cri = "abcdef0123456789"
	inv := NewRuntimeAttribution()
	c := dockerArtifact{ID: docker, Name: "/docker-owner", Mounts: []dockerMountPoint{
		{Source: "/etc/cron.d", Destination: "/cron", Type: "bind", RW: true},
		{Source: "/root/.ssh", Destination: "/ssh", Type: "bind", RW: false},
	}}
	c.GraphDriver.Data.UpperDir = "/custom/docker/overlay2/marker-layer/diff"
	inv.addDocker(c)
	inv.addDockerMounts(c, true)
	var workload criArtifact
	if err := decodeRuntimeJSON([]byte(`{"status":{"metadata":{"name":"cri-owner"},"mounts":[{"hostPath":"/srv/test","containerPath":"/test","readonly":false},{"hostPath":"/root/.ssh","containerPath":"/ssh","readonly":true}]}}`), &workload); err != nil {
		t.Fatal(err)
	}
	inv.addCRI(cri, workload)
	inv.finalizeMounts(s.src)
	runtimeTestFile(t, s.root, "/sys/fs/cgroup/test/release_agent", "/srv/test/agent\n", 0o600)
	runtimeTestFile(t, s.root, "/sys/fs/cgroup/test/crio-"+cri+".scope/notify_on_release", "1\n", 0o600)
	runtimeTestFile(t, s.root, "/sys/fs/cgroup/clean/release_agent", "\n", 0o600)
	got := s.collectReleaseAgents(inv)
	if len(got) != 1 || !strings.Contains(strings.Join(got[0].RiskReasons, " "), "cri-owner (abcdef012345)") ||
		!strings.Contains(strings.Join(got[0].RiskReasons, " "), "不证明该容器写入") {
		t.Fatalf("release agent evidence: %+v", got)
	}
	runtimeTestFile(t, s.root, "/etc/cron.d/marker", "# benign marker-layer reference\n", 0o600)
	runtimeTestFile(t, s.root, "/root/.ssh/authorized_keys", "# read-only mount is not writer evidence\n", 0o600)
	got = s.collectHostContainerPersistence(inv)
	if len(got) != 1 || got[0].RiskScore != 15 || !strings.Contains(strings.Join(got[0].RiskReasons, " "), "docker-owner (0123456789ab)") ||
		!strings.Contains(strings.Join(got[0].RiskReasons, " "), "文件内容引用") {
		t.Fatalf("host persistence evidence: %+v", got)
	}
}
