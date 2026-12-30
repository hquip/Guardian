package collector

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestDockerArtifactRisk(t *testing.T) {
	var c dockerArtifact
	raw := `{"ID":"abc","Name":"/example","State":{"Running":false,"Status":"exited"},"Path":"sh","Args":["-c","curl example | sh"],"HostConfig":{"Privileged":true,"PidMode":"host","NetworkMode":"host","Binds":["/etc:/host/etc:ro"]}}`
	if err := decodeRuntimeJSON([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	if r := c.workload().risk(); c.state() != "exited" || r.score != 190 || len(r.reasons) != 5 {
		t.Fatalf("state=%s, risk=%+v", c.state(), r)
	}
	c = dockerArtifact{}
	c.State.Running = true
	if c.state() != "running" || c.workload().risk().score != 0 {
		t.Fatalf("unexpected benign Docker result: %+v", c)
	}
	c.MountPoints = map[string]dockerMountPoint{"/sock": {Source: "/run/docker.sock", Destination: "/sock"}}
	if r := c.workload().risk(); r.score != 45 {
		t.Fatalf("offline mount: %+v", r)
	}
	for _, bad := range []string{"null", "{\"HostConfig\":"} {
		if err := decodeRuntimeJSON([]byte(bad), &c); err == nil {
			t.Errorf("decoded invalid JSON %q", bad)
		}
	}
}

func TestContainerAPIEndpoints(t *testing.T) {
	unit := "[Service]\nExecStart=/usr/bin/dockerd -H fd:// \\\n  --host='tcp://127.0.0.1:2375' -Htcp://[::]:2376 --tlsverify=false\n"
	configs := dockerUnitConfigs(unit)
	if len(configs) != 1 {
		t.Fatalf("configs=%+v", configs)
	}
	endpoints := configs[0].endpoints()
	if strings.Join(endpoints, " ") != "127.0.0.1:2375 [::]:2376" {
		t.Fatalf("endpoints=%v", endpoints)
	}
	if dockerEndpointRisk(endpoints[0], false).score >= 30 || dockerEndpointRisk(endpoints[1], false).score < 60 {
		t.Fatal("loopback and external endpoints were not distinguished")
	}
	if c := dockerAPIFlags([]string{"--tlsverify", "-H", "tcp://0.0.0.0:2376"}); len(c.endpoints()) != 0 {
		t.Fatal("verified TLS was flagged as unauthenticated")
	}
	if c := dockerAPIFlags([]string{"-H", "tcp://user:secret@host:2375", "-H", "tcp://:2375"}); strings.Join(c.endpoints(), " ") != "0.0.0.0:2375" {
		t.Fatalf("unexpected redacted endpoints %v", c.endpoints())
	}
	for _, ip := range []string{"127.3.0.1:2375", "[::1]:2376", "localhost:2375"} {
		if !loopbackDockerEndpoint(ip) {
			t.Errorf("%s is loopback", ip)
		}
	}
	table := " sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode\n" +
		" 0: 0100007F:0947 00000000:0000 0A 0:0 0:0 0 0 0 321\n" +
		" 1: 00000000000000000000000000000000:0948 0:0 0A 0:0 0:0 0 0 0 322\n" +
		" 2: 00000000000000000000000001000000:0948 0:0 0A 0:0 0:0 0 0 0 323\n" +
		" 3: 00000000:0947 0:0 01 0:0 0:0 0 0 0 324\n" +
		" 4: 00000000:ZZZZ 0:0 0A 0:0 0:0 0 0 0 325\n"
	got := parseDockerListeners(table, true, nil)
	if len(got) != 3 || got[0].address != "127.0.0.1:2375" || got[1].address != "[::]:2376" || got[2].address != "[::1]:2376" || got[2].inode != "323" {
		t.Fatalf("listeners=%+v", got)
	}
}

func TestContainerDockerEvents(t *testing.T) {
	cases := []struct {
		event string
		score int
	}{
		{`{"Type":"container","Action":"exec_create: sh -c chroot /host"}`, 45},
		{`{"Type":"container","Status":"exec_start: nsenter"}`, 45},
		{`{"Type":"container","Action":"create","Actor":{"Attributes":{"privileged":"true"}}}`, 60},
		{`{"Type":"image","Action":"create","Actor":{"Attributes":{"privileged":"true"}}}`, 0},
		{`{"Type":"container","Action":"exec_start: sh -c echo ok"}`, 0},
		{`{}`, 0},
	}
	for _, tc := range cases {
		var e dockerEvent
		if err := json.Unmarshal([]byte(tc.event), &e); err != nil {
			t.Fatal(err)
		}
		if r := e.risk(); r.score != tc.score {
			t.Errorf("%s: %+v, want %d", tc.event, r, tc.score)
		}
	}
}

func TestContainerCRIAndOCI(t *testing.T) {
	var c criArtifact
	raw := `{"status":{"state":"CONTAINER_EXITED","mounts":[{"hostPath":"/etc","containerPath":"/config"}]},"info":{"config":{"command":["sh","-c","nsenter"],"linux":{"securityContext":{"privileged":true,"namespaceOptions":{"pid":2,"network":"NODE"}}}}}}`
	if err := decodeRuntimeJSON([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	if r := c.workload().risk(); r.score != 190 {
		t.Fatalf("CRI risk=%+v", r)
	}
	var ctr ctrArtifact
	raw = `{"Spec":{"process":{"args":["sh"]},"mounts":[{"source":"/var/lib/kubelet/pods/p/volumes/kubernetes.io~projected/token","destination":"/var/run/secrets"}],"linux":{"namespaces":[{"type":"network","path":"/run/netns/test"},{"type":"pid"}]}}}`
	if err := decodeRuntimeJSON([]byte(raw), &ctr); err != nil {
		t.Fatal(err)
	}
	if r := ctr.workload().risk(); r.score != 0 {
		t.Fatalf("standard kubelet mount: %+v", r)
	}
	ctr = ctrArtifact{}
	raw = `{"Spec":{"linux":{"namespaces":[{"type":"pid","path":"/proc/1/ns/pid"}],"resources":{"devices":[{"allow":true,"type":"a","access":"rwm"}]}}}}`
	if err := decodeRuntimeJSON([]byte(raw), &ctr); err != nil {
		t.Fatal(err)
	}
	ctr.Spec.Process.Capabilities.Bounding = make([]string, 25)
	if r := ctr.workload().risk(); r.score != 105 {
		t.Fatalf("OCI risk=%+v", r)
	}
	ctr = ctrArtifact{}
	if err := decodeRuntimeJSON([]byte("{\"Spec\":{\"linux\":{}}}"), &ctr); err != nil || ctr.workload().risk().score != 45 {
		t.Fatalf("OCI absence of namespace declarations should indicate host namespaces: %v", err)
	}
}

func TestContainerEscapeSignals(t *testing.T) {
	for _, data := range []string{"0::/docker/0123", "0::/system.slice/docker-ab12.scope", "0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-abc.scope", "9:pids:/crio-xyz.scope", "9:pids:/containerd/xyz"} {
		if !containerCgroup(data) {
			t.Errorf("missing container cgroup %q", data)
		}
	}
	for _, data := range []string{"", "0::/", "0::/system.slice/docker.service", "0::/foo/notkubepods/ok", "docker"} {
		if containerCgroup(data) {
			t.Errorf("identified non-container cgroup %q", data)
		}
	}
	host := map[string]string{"mnt": "mnt:[1]", "pid": "pid:[2]", "net": "net:[3]", "uts": "uts:[4]"}
	if r := sharedContainerNamespace(host, host); r.score != 140 || len(r.reasons) != 4 {
		t.Fatalf("namespace risk=%+v", r)
	}
	if r := sharedContainerNamespace(host, map[string]string{"uts": "uts:[4]", "net": "net:[9]"}); r.score != 0 {
		t.Fatalf("isolated namespace risk=%+v", r)
	}
	if releaseAgentRisk(false).score != 65 || releaseAgentRisk(true).score != 85 {
		t.Fatal("release_agent risk thresholds not applied")
	}
	for _, v := range []struct {
		p     string
		m     os.FileMode
		score int
	}{
		{"etc/cron.d/name", 0o644, 30}, {"etc/systemd/system/unit", os.ModeSymlink, 30}, {"root/.ssh/authorized_keys", 0o644, 55},
		{"etc/ld.so.preload", 0o644, 55}, {"tmp/exec", 0o755, 40}, {"tmp/a.py", 0o644, 40}, {"tmp/a", 0o600, 0}, {"usr/bin/app", 0o755, 0},
	} {
		if r := overlayArtifactRisk(v.p, v.m); r.score != v.score {
			t.Errorf("overlay %q: %+v, want %d", v.p, r, v.score)
		}
	}
	for line, want := range map[string]int{"[Unit]": 0, "# /host/bin/sh": 0, "ExecStart=/usr/bin/docker run": 45, "command=\"chroot /host\" ssh-ed25519 key": 45} {
		if r := hostContainerPersistenceRisk(line); r.score != want {
			t.Errorf("%q: %+v, want %d", line, r, want)
		}
	}
}

func TestRuntimeAttributionParsing(t *testing.T) {
	const id = "0123456789abcdef"
	for _, group := range []string{"/docker/" + id, "/system.slice/docker-" + id + ".scope", "/crio-" + id + ".scope", "/kubepods.slice/cri-containerd-" + id + ".scope/tasks"} {
		if got := processContainerID("9:cpu:/\n0::" + group + "\n"); got != id {
			t.Errorf("group %q: got %q", group, got)
		}
	}
	for _, raw := range []string{"", "0::/system.slice/docker.service", "0::/docker/0123", "0::/user/docker-" + id + ".scope-other", "0::/foo/prefixdocker/" + id} {
		if got := processContainerID(raw); got != "" {
			t.Errorf("malformed cgroup %q yielded %q", raw, got)
		}
	}
	const mount = `11 1 0:4 / / rw - overlay overlay rw,upperdir=/custom\040root/overlay2/layer/diff`
	if got := mountInfoOverlayLayer(mount); got != "/custom root/overlay2/layer" {
		t.Fatalf("layer=%q", got)
	}
	for _, malformed := range []string{"", strings.Replace(mount, " / / ", " / /elsewhere ", 1), strings.Replace(mount, "/diff", "/../diff", 1), strings.Replace(mount, "overlay2", "overlay", 1)} {
		if got := mountInfoOverlayLayer(malformed); got != "" {
			t.Errorf("malformed mountinfo %q yielded %q", malformed, got)
		}
	}
}
