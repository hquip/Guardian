package container

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"

	"guardian/collector/shared"
)

type runtimeMount struct {
	Source, Destination string
}

type runtimeWorkload struct {
	privileged, hostPID, hostNetwork bool
	mounts                           []runtimeMount
	command                          string
}

func (w runtimeWorkload) risk() (r shared.RiskAccumulator) {
	if w.privileged {
		r.Add(60, "特权容器")
	}
	if w.hostPID {
		r.Add(30, "共享宿主 PID 命名空间")
	}
	if w.hostNetwork {
		r.Add(15, "共享宿主网络")
	}
	for _, m := range w.mounts {
		dest := path.Clean(m.Destination)
		if sensitiveRuntimePath(m.Source) || dest == "/host" || strings.HasPrefix(dest, "/host/") {
			r.Add(45, "挂载宿主敏感路径: "+m.Source+" → "+m.Destination)
			break
		}
	}
	if suspiciousRuntimeCommand(w.command) {
		r.Add(40, "可疑容器启动/执行命令")
	}
	return r
}

func sensitiveRuntimePath(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	p = path.Clean(p)
	switch path.Base(p) {
	case "docker.sock", "containerd.sock", "crio.sock":
		return true
	}
	if p == "/" || p == "/var" || p == "/var/lib" || p == "/run" || p == "/var/run" {
		return true
	}
	for _, root := range []string{"/host", "/etc", "/proc", "/sys", "/dev", "/root", "/var/lib/docker", "/var/lib/containerd", "/var/lib/containers", "/var/lib/kubelet", "/var/log", "/var/spool/cron", "/usr", "/bin", "/sbin", "/lib", "/lib64"} {
		if p == root || strings.HasPrefix(p, root+"/") {
			return true
		}
	}
	return false
}

var runtimeCommandSignal = regexp.MustCompile(
	`(?i)(\b(nsenter|chroot|socat|xmrig|kinsing|masscan)\b|/dev/tcp/|/host/|/(docker|containerd|crio)\.sock\b|\b(base64|openssl)\b[^|;\n]*\s(-d|--decode)\b|\b(curl|wget)\b[^|;\n]*\|\s*(/bin/)?(ba|da|z|k)?sh\b)`)
var hostContainerSignal = regexp.MustCompile(
	`(?i)(\b(docker|crictl|containerd|nsenter|chroot|kubectl|podman)\b|/host(/|\b)|/var/lib/(docker|containerd|containers|kubelet)/|/(docker|containerd|crio)\.sock\b)`)

func suspiciousRuntimeCommand(s string) bool { return runtimeCommandSignal.MatchString(s) }

type dockerHostConfig struct {
	Privileged           bool
	PidMode, NetworkMode string
	Binds                []string
	Mounts               []struct {
		Source, Target, Type string
		ReadOnly             bool
	}
}

type dockerMountPoint struct {
	Source, Destination, Type string
	RW                        bool
}

type dockerArtifact struct {
	ID, Name, Path string
	Args           []string
	State          struct {
		Running bool
		Status  string
	}
	Config struct {
		Image           string
		Cmd, Entrypoint []string
	}
	HostConfig  dockerHostConfig
	Mounts      []dockerMountPoint
	MountPoints map[string]dockerMountPoint
	GraphDriver struct{ Data struct{ UpperDir string } }
}

func (c dockerArtifact) state() string {
	if c.State.Status != "" {
		return c.State.Status
	}
	if c.State.Running {
		return "running"
	}
	return "stopped"
}

func (c dockerArtifact) workload() runtimeWorkload {
	h := c.HostConfig
	w := runtimeWorkload{privileged: h.Privileged, hostPID: h.PidMode == "host", hostNetwork: h.NetworkMode == "host"}
	w.command = strings.Join(c.Config.Entrypoint, " ") + " " + strings.Join(c.Config.Cmd, " ")
	if c.Path != "" {
		w.command += " " + c.Path + " " + strings.Join(c.Args, " ")
	}
	for _, m := range c.Mounts {
		w.mounts = append(w.mounts, runtimeMount{m.Source, m.Destination})
	}
	for _, mount := range c.MountPoints {
		w.mounts = append(w.mounts, runtimeMount{mount.Source, mount.Destination})
	}
	for _, mount := range h.Mounts {
		w.mounts = append(w.mounts, runtimeMount{mount.Source, mount.Target})
	}
	for _, bind := range h.Binds {
		fields := strings.SplitN(bind, ":", 3)
		if len(fields) >= 2 {
			w.mounts = append(w.mounts, runtimeMount{fields[0], fields[1]})
		}
	}
	return w
}

type runtimeList struct {
	Containers []struct{ ID string }
}

type ociRuntimeSpec struct {
	Process struct {
		Args         []string
		Capabilities struct{ Bounding []string }
	}
	Mounts []struct {
		runtimeMount
		Type    string
		Options []string
	}
	Linux *struct {
		Namespaces []struct{ Type, Path string }
		Resources  struct {
			Devices []struct {
				Allow        bool
				Type, Access string
				Major, Minor *int64
			}
		}
	}
}

type criArtifact struct {
	Status struct {
		Metadata struct{ Name string }
		State    string
		Image    struct{ Image string }
		Mounts   []struct {
			HostPath, ContainerPath string
			Readonly                *bool
		}
	}
	Info struct {
		RuntimeSpec *ociRuntimeSpec
		Privileged  bool
		Config      struct {
			Command, Args []string
			Linux         struct {
				SecurityContext struct {
					Privileged       bool
					NamespaceOptions struct{ Pid, Network json.RawMessage }
				}
			}
		}
	}
}

func (c criArtifact) workload() runtimeWorkload {
	sc := c.Info.Config.Linux.SecurityContext
	w := runtimeWorkload{privileged: sc.Privileged || c.Info.Privileged,
		hostPID: criNodeNamespace(sc.NamespaceOptions.Pid), hostNetwork: criNodeNamespace(sc.NamespaceOptions.Network)}
	w.command = strings.Join(c.Info.Config.Command, " ") + " " + strings.Join(c.Info.Config.Args, " ")
	for _, m := range c.Status.Mounts {
		if !generatedRuntimeMount(m.HostPath) {
			w.mounts = append(w.mounts, runtimeMount{m.HostPath, m.ContainerPath})
		}
	}
	if c.Info.RuntimeSpec != nil {
		c.Info.RuntimeSpec.apply(&w)
	}
	return w
}

func criNodeNamespace(v json.RawMessage) bool {
	return string(v) == "2" || strings.EqualFold(string(v), `"NODE"`)
}

type ctrArtifact struct {
	ID, Image string
	Spec      *ociRuntimeSpec
	Labels    map[string]string
}

func (c ctrArtifact) workload() (w runtimeWorkload) {
	if c.Spec != nil {
		c.Spec.apply(&w)
	}
	return w
}

func (s ociRuntimeSpec) apply(w *runtimeWorkload) {
	w.command += " " + strings.Join(s.Process.Args, " ")
	for _, m := range s.Mounts {
		if !generatedRuntimeMount(m.Source) {
			w.mounts = append(w.mounts, m.runtimeMount)
		}
	}
	if s.Linux == nil {
		return
	}
	for _, d := range s.Linux.Resources.Devices {
		if d.Allow && (d.Type == "a" || d.Type == "") && d.Major == nil && d.Minor == nil && d.Access == "rwm" &&
			len(s.Process.Capabilities.Bounding) >= 25 {
			w.privileged = true
			break
		}
	}
	pidIsolated, netIsolated := false, false
	for _, ns := range s.Linux.Namespaces {
		switch ns.Type {
		case "pid":
			pidIsolated = ns.Path != "/proc/1/ns/pid"
		case "network":
			netIsolated = ns.Path != "/proc/1/ns/net"
		}
	}
	w.hostPID = w.hostPID || !pidIsolated
	w.hostNetwork = w.hostNetwork || !netIsolated
}

func generatedRuntimeMount(source string) bool {
	source = path.Clean(source)
	if strings.HasPrefix(source, "/var/lib/kubelet/pods/") {
		rel := strings.TrimPrefix(source, "/var/lib/kubelet/pods/")
		_, rel, ok := strings.Cut(rel, "/")
		return ok && (rel == "etc-hosts" || strings.HasPrefix(rel, "volumes/") || strings.HasPrefix(rel, "volume-subpaths/") || strings.HasPrefix(rel, "containers/"))
	}
	if strings.HasPrefix(source, "/var/lib/containerd/io.containerd.grpc.v1.cri/sandboxes/") ||
		strings.HasPrefix(source, "/var/lib/containers/storage/overlay-containers/") {
		return path.Base(source) == "resolv.conf" || path.Base(source) == "hostname" || path.Base(source) == "hosts" || path.Base(source) == "shm"
	}
	return false
}

type dockerAPIConfig struct {
	Hosts      []string
	TLSVerify  *bool  `json:"tlsverify"`
	ConfigFile string `json:"-"`
}

func dockerAPIFlags(argv []string) (c dockerAPIConfig) {
	for i := 0; i < len(argv); i++ {
		flag, val, hasValue := strings.Cut(argv[i], "=")
		switch flag {
		case "-H", "--host":
			if !hasValue && i+1 < len(argv) {
				i++
				val = argv[i]
			}
			c.Hosts = append(c.Hosts, val)
		case "--tlsverify":
			b, err := strconv.ParseBool(val)
			if !hasValue || err == nil {
				b = !hasValue || b
				c.TLSVerify = &b
			}
		case "--config-file":
			if !hasValue && i+1 < len(argv) {
				i++
				val = argv[i]
			}
			c.ConfigFile = val
		default:
			if strings.HasPrefix(flag, "-Htcp://") && !hasValue {
				c.Hosts = append(c.Hosts, strings.TrimPrefix(flag, "-H"))
			}
		}
	}
	return c
}

func dockerUnitConfigs(data string) (out []dockerAPIConfig) {
	data = strings.ReplaceAll(strings.ReplaceAll(data, "\r\n", "\n"), "\\\n", " ")
	service, sectionFound := false, false
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			service, sectionFound = line == "[Service]", true
			continue
		}
		if sectionFound && !service {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != "ExecStart" {
			continue
		}
		fields := strings.Fields(strings.ReplaceAll(strings.ReplaceAll(value, "\"", ""), "'", ""))
		if len(fields) == 0 {
			out = nil
			continue
		}
		if path.Base(strings.TrimLeft(fields[0], "-+!:@")) == "dockerd" {
			out = append(out, dockerAPIFlags(fields[1:]))
		}
	}
	return out
}

func (c dockerAPIConfig) verifiesTLS() bool { return c.TLSVerify != nil && *c.TLSVerify }

func (c dockerAPIConfig) endpoints() []string {
	if c.verifiesTLS() {
		return nil
	}
	return c.tcpEndpoints()
}

func (c dockerAPIConfig) tcpEndpoints() []string {
	var out []string
	for _, h := range c.Hosts {
		u, err := url.Parse(h)
		if err != nil || u.Scheme != "tcp" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Host == "" {
			continue
		}
		host, port := u.Hostname(), u.Port()
		if host == "" {
			host = "0.0.0.0"
		}
		if port == "" {
			port = "2375"
		}
		out = append(out, net.JoinHostPort(host, port))
	}
	return out
}

func loopbackDockerEndpoint(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	if zone := strings.IndexByte(host, '%'); zone >= 0 {
		host = host[:zone]
	}
	return net.ParseIP(host).IsLoopback()
}

func dockerEndpointRisk(addr string, observed bool) (r shared.RiskAccumulator) {
	reason := "Docker TCP 未启用 TLS 客户端验证"
	if observed {
		reason = "Docker 常用 TCP 端口监听，认证状态未核实"
	}
	if loopbackDockerEndpoint(addr) {
		r.Add(25, reason+"（仅回环）")
	} else if observed {
		r.Add(40, reason+"（非回环）")
	} else {
		r.Add(70, reason+"（非回环）")
	}
	return r
}

type dockerListener struct{ address, inode string }

func parseDockerListeners(data string, littleEndian bool, ports map[uint64]bool) (out []dockerListener) {
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || f[3] != "0A" {
			continue
		}
		addr, port, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		p, err := strconv.ParseUint(port, 16, 16)
		if err != nil || (p != 2375 && p != 2376 && !ports[p]) {
			continue
		}
		ip, err := hex.DecodeString(addr)
		if err != nil || len(ip) != 4 && len(ip) != 16 {
			continue
		}
		if littleEndian {
			for i := 0; i < len(ip); i += 4 {
				ip[i], ip[i+1], ip[i+2], ip[i+3] = ip[i+3], ip[i+2], ip[i+1], ip[i]
			}
		}
		out = append(out, dockerListener{net.JoinHostPort(net.IP(ip).String(), strconv.FormatUint(p, 10)), f[9]})
	}
	return out
}

type dockerEvent struct {
	Type, Action, Status, ID string
	Time                     int64
	Actor                    struct {
		ID         string
		Attributes map[string]string
	}
}

func (e dockerEvent) risk() (r shared.RiskAccumulator) {
	action := e.Action
	if action == "" {
		action = e.Status
	}
	kind, command, _ := strings.Cut(action, ":")
	if e.Type != "" && e.Type != "container" {
		return r
	}
	switch kind {
	case "exec_create", "exec_start", "create":
		if strings.EqualFold(e.Actor.Attributes["privileged"], "true") {
			r.Add(60, "Docker 事件：特权 "+kind)
		}
		if suspiciousRuntimeCommand(command + " " + e.Actor.Attributes["command"]) {
			r.Add(45, "Docker 事件：可疑 "+kind)
		}
	}
	return r
}

func decodeRuntimeJSON(data []byte, dst any) error {
	if strings.TrimSpace(string(data)) == "null" {
		return errors.New("JSON 为 null")
	}
	return json.Unmarshal(data, dst)
}

func overlayRelevantDir(p string) bool {
	switch p {
	case "etc", "etc/systemd", "root", "root/.ssh":
		return true
	}
	return strings.HasPrefix(p, "etc/cron") || p == "etc/systemd/system" || strings.HasPrefix(p, "etc/systemd/system/") ||
		p == "tmp" || strings.HasPrefix(p, "tmp/")
}

func overlayArtifactRisk(rel string, mode os.FileMode) (r shared.RiskAccumulator) {
	switch {
	case rel == "etc/ld.so.preload", rel == "root/.ssh/authorized_keys", rel == "root/.ssh/authorized_keys2":
		r.Add(55, "overlay2 层包含敏感加载/授权文件，需核查所属镜像或容器")
	case rel == "etc/crontab", strings.HasPrefix(rel, "etc/cron"), strings.HasPrefix(rel, "etc/systemd/system/"):
		r.Add(30, "overlay2 层包含计划任务或 systemd 落地，需核查所属镜像或容器")
	case strings.HasPrefix(rel, "tmp/") && mode.IsRegular():
		ext := strings.ToLower(path.Ext(rel))
		if mode.Perm()&0o111 != 0 || ext == ".sh" || ext == ".bash" || ext == ".py" || ext == ".pl" || ext == ".rb" {
			r.Add(40, "overlay2 层的 /tmp 包含可执行文件或脚本")
		}
	}
	return r
}

var runtimeCgroupPath = regexp.MustCompile("(?i)(^|/)(docker(/|-[[:xdigit:]]+\\.scope)|cri-containerd([/-]|$)|crio([/-]|$)|containerd(/|-[[:xdigit:]]+\\.scope)|kubepods([/.-]|$))")

var runtimeCgroupID = regexp.MustCompile(`(?i)/(?:docker[-/]|cri-containerd[-/]|crio[-/]|containerd[-/])([a-f0-9]{12,64})(?:\.scope)?(?:/|$)`)
var runtimeKubeCgroupID = regexp.MustCompile(`(?i)/([a-f0-9]{64})(?:/|$)`)

func cgroupPathContainerID(group string) string {
	if m := runtimeCgroupID.FindStringSubmatch(group); m != nil {
		return strings.ToLower(m[1])
	}
	if runtimeCgroupPath.MatchString(group) && strings.Contains(group, "/kubepods") {
		if matches := runtimeKubeCgroupID.FindAllStringSubmatch(group, -1); len(matches) != 0 {
			return strings.ToLower(matches[len(matches)-1][1])
		}
	}
	return ""
}

func processContainerID(data string) string {
	for _, line := range strings.Split(data, "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) == 3 {
			if id := cgroupPathContainerID(fields[2]); id != "" {
				return id
			}
		}
	}
	return ""
}

func overlayLayerUpperDir(upper string) string {
	if !path.IsAbs(upper) || path.Clean(upper) != upper || path.Base(upper) != "diff" {
		return ""
	}
	layer := path.Dir(upper)
	if path.Base(path.Dir(layer)) != "overlay2" || path.Base(layer) == "l" {
		return ""
	}
	return layer
}

var mountInfoPathEscapes = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

func mountInfoOverlayLayer(data string) string {
	for _, line := range strings.Split(data, "\n") {
		left, right, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		fields, fs := strings.Fields(left), strings.Fields(right)
		if len(fields) < 6 || fields[3] != "/" || fields[4] != "/" || len(fs) != 3 || (fs[0] != "overlay" && fs[0] != "fuse-overlayfs" && fs[0] != "fuse.fuse-overlayfs") {
			continue
		}
		for _, option := range strings.Split(fs[2], ",") {
			if upper, ok := strings.CutPrefix(option, "upperdir="); ok {
				return overlayLayerUpperDir(mountInfoPathEscapes.Replace(upper))
			}
		}
	}
	return ""
}

func containerCgroup(data string) bool {
	for _, line := range strings.Split(data, "\n") {
		_, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		_, group, ok := strings.Cut(rest, ":")
		if ok && runtimeCgroupPath.MatchString(group) {
			return true
		}
	}
	return false
}

var hostNamespaceNames = [...]string{"mnt", "pid", "net", "ipc", "uts"}

func sharedContainerNamespace(host, actual map[string]string) (r shared.RiskAccumulator) {
	for _, kind := range hostNamespaceNames {
		if host[kind] == "" || host[kind] != actual[kind] {
			continue
		}
		switch kind {
		case "mnt":
			r.Add(65, "容器 cgroup 中的进程共享 PID 1 的挂载命名空间，需核查逃逸")
		case "pid":
			r.Add(35, "容器 cgroup 中的进程共享 PID 1 的 PID 命名空间，需排除 hostPID")
		case "net":
			r.Add(30, "容器 cgroup 中的进程共享 PID 1 的网络命名空间，需排除 hostNetwork")
		case "ipc", "uts":
			r.Add(10, "同时共享 PID 1 的 "+kind+" 命名空间")
		}
	}
	if r.Score < 30 {
		return shared.RiskAccumulator{}
	}
	return r
}

func releaseAgentRisk(enabled bool) (r shared.RiskAccumulator) {
	r.Add(65, "cgroup v1 release_agent 非空，核查是否为授权的宿主机配置")
	if enabled {
		r.Add(20, "同一层级存在 notify_on_release=1")
	}
	return r
}

func releaseAgentRuntime(name string, layers map[string]string) string {
	name = path.Clean(name)
	for dir := path.Dir(name); dir != "/" && dir != "."; dir = path.Dir(dir) {
		if id := layers[dir]; id != "" {
			return "Docker 容器: " + id
		}
	}
	if rel, ok := strings.CutPrefix(name, "/var/lib/docker/overlay2/"); ok {
		layer, _, _ := strings.Cut(rel, "/")
		return "Docker overlay2 层: " + layer
	}
	if rel, ok := strings.CutPrefix(name, "/var/lib/containers/storage/overlay-containers/"); ok {
		id, _, _ := strings.Cut(rel, "/")
		return "containers/storage 容器: " + id
	}
	if strings.HasPrefix(name, "/var/lib/containerd/") {
		return "containerd 数据目录（未确定容器）"
	}
	if strings.HasPrefix(name, "/var/lib/containers/") {
		return "containers/storage 数据目录（未确定容器）"
	}
	return ""
}

var runtimeReferenceToken = regexp.MustCompile(`[[:alnum:]_-]+`)

func hostContainerPersistenceRisk(line string) (r shared.RiskAccumulator) {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, ";") && hostContainerSignal.MatchString(line) {
		r.Add(45, "宿主持久化配置包含容器工具或挂载路径特征，需核查来源")
	}
	return r
}
