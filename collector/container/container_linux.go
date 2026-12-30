//go:build linux

package container

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

const Category = "容器"

func CollectContainers() []model.PersistenceItem {
	return (RuntimeSources{src: shared.SourceFor(model.DimPersistence, "服务端取证补全")}).collectContainers()
}

func (s RuntimeSources) collectContainers() []model.PersistenceItem {
	inv := NewRuntimeAttribution()
	docker := s.collectDockerRuntime(inv, true)
	s.completeDockerAttribution(inv)
	persistence := s.withPart("容器关联宿主持久化")
	inv.addOfflineDockerMounts(persistence)
	cri := s.collectCRI(inv)
	inv.finalizeMounts(persistence.src)
	checks := []func() []model.PersistenceItem{
		func() []model.PersistenceItem { return s.collectDockerOverlay(inv.layers) },
		func() []model.PersistenceItem {
			return s.withPart("容器宿主机取证").collectHostContainerArtifacts(inv)
		},
		func() []model.PersistenceItem { return persistence.collectHostContainerPersistence(inv) },
		s.collectStaticPods,
		func() []model.PersistenceItem {
			if !k8sAPIOn.Load() {
				return nil
			}
			return s.collectKubernetesAPI()
		},
		s.withPart("Kubernetes 审计").collectKubernetesAudit,
	}
	results := make([]chan []model.PersistenceItem, len(checks))
	for i, check := range checks {
		results[i] = make(chan []model.PersistenceItem, 1)
		go func() { results[i] <- check() }()
	}
	out := append(docker, cri...)
	for _, result := range results {
		out = append(out, (<-result)...)
	}
	return out
}

func (s RuntimeSources) socket(name string) (*model.PersistenceItem, bool) {
	fi, err := os.Stat(s.Path(name))
	if err != nil {
		s.FileError(name, err)
		return nil, false
	}
	if fi.Mode()&os.ModeSocket == 0 {
		s.src.NotFound(name, "路径不是 Unix socket")
		return nil, false
	}
	s.src.Read(name, 1, "")
	mode := fi.Mode().Perm()
	var r shared.RiskAccumulator
	r.Add(8, "容器运行时控制面 socket")
	if mode&0o002 != 0 {
		r.Add(55, "运行时 socket 对任意用户可写")
	} else if mode&0o020 != 0 {
		r.Add(18, "运行时 socket 对组成员可写，核查组成员")
	}
	item := shared.ScoredPersistence(Category, filepath.Base(name), mode.String(), name, r)
	return &item, true
}

func runtimeFinding(name, summary, location string, w runtimeWorkload) []model.PersistenceItem {
	r := w.risk()
	if len(r.Reasons) == 0 {
		return nil
	}
	return []model.PersistenceItem{shared.ScoredPersistence(Category, name, summary, location, r)}
}

func (s RuntimeSources) collectDockerRuntime(inv *RuntimeAttribution, findings bool) (out []model.PersistenceItem) {
	ctx, cancel := context.WithTimeout(context.Background(), 24*time.Second)
	defer cancel()
	foundSocket := false
	for _, socket := range []string{"/var/run/docker.sock", "/run/docker.sock"} {
		if item, ok := s.socket(socket); ok {
			if findings {
				out = append(out, *item)
			}
			foundSocket = true
			break
		}
	}
	configuredEndpoint := os.Getenv("DOCKER_HOST") != "" || os.Getenv("DOCKER_CONTEXT") != ""
	_, dockerLookupErr := exec.LookPath("docker")
	var host string
	if dockerLookupErr == nil {
		host = s.LocalDockerHost(ctx)
	}
	docker := func(source string, args []string, parse func([]byte, bool) (int, bool, error)) {
		if !foundSocket && !configuredEndpoint && errors.Is(dockerLookupErr, exec.ErrNotFound) {
			s.src.NotFound(source, "未发现 docker.sock 且未安装 docker 命令")
			return
		}
		if host == "" && dockerLookupErr == nil {
			s.src.NotFound(source, "未确认本机 Docker Unix socket；不连接非本机 Docker 端点")
			return
		}
		s.commandEnv(ctx, source, "docker", append([]string{"--host", host}, args...), append(os.Environ(), "DOCKER_CONTEXT="), parse)
	}
	if inv != nil {
		docker("docker info (DockerRootDir)", []string{"info", "--format", "{{.DockerRootDir}}"}, func(data []byte, partial bool) (int, bool, error) {
			root := strings.TrimSpace(string(data))
			if partial {
				return 0, false, nil
			}
			if !filepath.IsAbs(root) || filepath.Clean(root) != root || strings.ContainsAny(root, "\r\n\x00") {
				return 0, false, errors.New("无效 DockerRootDir")
			}
			inv.roots[root] = true
			return 1, false, nil
		})
	}
	known := make(map[string]bool)
	privileged := make(map[string]bool)
	add := func(c dockerArtifact, id, location string, hostConfigRead, inspected bool) {
		if c.ID == "" {
			c.ID = id
		}
		if hostConfigRead {
			known[c.ID] = true
		}
		privileged[c.ID] = c.HostConfig.Privileged
		if inv != nil {
			inv.addDocker(c)
			if inspected && findings {
				inv.addDockerMounts(c, true)
			}
		}
		if !findings {
			return
		}
		name := strings.TrimPrefix(c.Name, "/")
		if name == "" {
			name = c.ID
		}
		out = append(out, runtimeFinding(name, fmt.Sprintf("%s (Docker: %s)", c.Config.Image, c.state()), location, c.workload())...)
	}
	var ids []string
	docker("docker ps -a -q", []string{"ps", "-a", "-q", "--no-trunc"}, func(data []byte, partial bool) (int, bool, error) {
		if partial {
			return 0, false, nil
		}
		for _, id := range runtimeColumns(data, false) {
			if runtimeID(id) {
				ids = append(ids, id)
			}
		}
		if len(ids) > runtimeObjectLimit {
			ids = ids[:runtimeObjectLimit]
			return len(ids), true, nil
		}
		return len(ids), false, nil
	})
	for start := 0; start < len(ids); start += 32 {
		if ctx.Err() != nil {
			s.src.HitLimit("docker inspect", start, "容器清单采集超时")
			break
		}
		end := min(start+32, len(ids))
		source := fmt.Sprintf("docker inspect [%d-%d]", start+1, end)
		docker(source, append([]string{"inspect", "--type", "container"}, ids[start:end]...), func(data []byte, partial bool) (int, bool, error) {
			if partial {
				return 0, false, nil
			}
			var items []dockerArtifact
			if err := decodeRuntimeJSON(data, &items); err != nil {
				return 0, false, err
			}
			for _, c := range items {
				if c.ID != "" {
					add(c, c.ID, source, true, true)
				}
			}
			return len(items), false, nil
		})
	}
	roots := []string{"/var/lib/docker"}
	if inv != nil {
		roots = SortedRuntimeKeys(inv.roots)
	}
	for _, root := range roots {
		dir := filepath.Join(root, "containers")
		s.entries(dir, runtimeObjectLimit, func(entry os.DirEntry) {
			id := entry.Name()
			if !entry.IsDir() || known[id] {
				return
			}
			dir := filepath.Join(dir, id)
			config := filepath.Join(dir, "config.v2.json")
			hostConfig := filepath.Join(dir, "hostconfig.json")
			var c dockerArtifact
			var h dockerHostConfig
			configOK := s.jsonFile(config, &c)
			hostOK := s.jsonFile(hostConfig, &h)
			if hostOK {
				c.HostConfig = h
			}
			if configOK || hostOK {
				location := config
				if !configOK {
					location = hostConfig
				}
				add(c, id, location, hostOK, false)
			}
		})
	}
	if !findings {
		return nil
	}
	docker("docker events (24h)", []string{"events", "--since", "24h", "--until", "0s", "--format", "{{json .}}"}, func(data []byte, partial bool) (int, bool, error) {
		scanner := bufio.NewScanner(bytes.NewReader(data))
		scanner.Buffer(make([]byte, 4096), runtimeFileLimit)
		count := 0
		var parseErr error
		for scanner.Scan() {
			if count == 4096 {
				return count, true, parseErr
			}
			count++
			if len(bytes.TrimSpace(scanner.Bytes())) == 0 {
				continue
			}
			var e dockerEvent
			if err := decodeRuntimeJSON(scanner.Bytes(), &e); err != nil {
				parseErr = err
				continue
			}
			id := e.Actor.ID
			if id == "" {
				id = e.ID
			}
			r := e.risk()
			action := e.Action
			if action == "" {
				action = e.Status
			}
			if action == "create" && privileged[id] && (e.Type == "" || e.Type == "container") && r.Score < 60 {
				r.Add(60, "Docker 创建事件关联当前特权容器配置")
			}
			if len(r.Reasons) > 0 {
				out = append(out, shared.ScoredPersistence(Category, "Docker "+strings.SplitN(action, ":", 2)[0], e.Actor.Attributes["name"], fmt.Sprintf("docker events / %s / %d", id, e.Time), r))
			}
		}
		if err := scanner.Err(); err != nil {
			return count, true, err
		}
		return count, false, parseErr
	})
	return out
}

const dockerOverlayMountsDir = "/var/lib/docker/image/overlay2/layerdb/mounts"

func (s RuntimeSources) collectDockerOverlay(layers map[string]string) (out []model.PersistenceItem) {
	const overlay = "/var/lib/docker/overlay2"
	const entryLimit = 16384
	remaining := entryLimit
	limited := false
	findingsLimited := false
	scan := func(layer, owner string) {
		if remaining <= 0 || findingsLimited {
			return
		}
		diff := filepath.Join(layer, "diff")
		info, err := os.Lstat(s.Path(diff))
		if err != nil {
			s.FileError(diff, err)
		}
		if err != nil || !info.IsDir() {
			return
		}
		s.WalkDir(diff, 8, &remaining, &limited, func(rel string, entry os.DirEntry) bool {
			if findingsLimited {
				return false
			}
			if entry.IsDir() {
				return overlayRelevantDir(filepath.ToSlash(rel))
			}
			info, err := entry.Info()
			if err != nil {
				s.FileError(filepath.Join(diff, rel), err)
				return false
			}
			r := overlayArtifactRisk(filepath.ToSlash(rel), info.Mode())
			if r.Score == 0 && info.Mode().IsRegular() && strings.HasPrefix(rel, "tmp/") {
				name := filepath.Join(diff, rel)
				f, err := s.open(name)
				if err != nil {
					s.FileError(name, err)
					return false
				}
				var prefix [2]byte
				n, err := io.ReadFull(f, prefix[:])
				f.Close()
				if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
					s.FileError(name, err)
				}
				if n == 2 && string(prefix[:]) == "#!" {
					r.Add(40, "overlay2 层的 /tmp 包含脚本")
				}
			}
			if len(r.Reasons) > 0 {
				if len(out) == runtimeObjectLimit {
					findingsLimited = true
					return false
				}
				if owner != "" {
					r.Add(0, "容器: "+owner)
				}
				out = append(out, shared.ScoredPersistence(Category, "overlay2 敏感路径", rel, filepath.Join(diff, rel), r))
			}
			return false
		})
	}
	for _, layer := range SortedRuntimeKeys(layers) {
		scan(layer, layers[layer])
	}
	source := overlay + "/*/diff"
	for layer := range layers {
		if filepath.Dir(layer) != overlay {
			source = "Docker overlay2 可写层"
			break
		}
	}
	if findingsLimited {
		s.src.HitLimit(source, len(out), "命中记录上限")
	} else if limited || remaining == 0 {
		s.src.HitLimit(source, entryLimit-remaining, "遍历条目或深度上限")
	} else if remaining < entryLimit {
		s.src.Read(source, entryLimit-remaining, "容器可写层")
	}
	return out
}

func (s RuntimeSources) collectCRI(inv *RuntimeAttribution) (out []model.PersistenceItem) {
	ctx, cancel := context.WithTimeout(context.Background(), 24*time.Second)
	defer cancel()
	for _, socket := range []string{"/run/containerd/containerd.sock", "/run/crio/crio.sock"} {
		if item, ok := s.socket(socket); ok {
			out = append(out, *item)
		}
	}
	type result struct {
		items     []model.PersistenceItem
		ids       map[string]bool
		artifacts map[string]criArtifact
	}
	containerd := make(chan result, 1)
	crio := make(chan result, 1)
	go func() {
		artifacts := make(map[string]criArtifact)
		items, ids := s.collectCRICTL(ctx, "/run/containerd/containerd.sock", artifacts)
		containerd <- result{items, ids, artifacts}
	}()
	go func() {
		artifacts := make(map[string]criArtifact)
		items, ids := s.collectCRICTL(ctx, "/run/crio/crio.sock", artifacts)
		crio <- result{items, ids, artifacts}
	}()
	c := <-containerd
	for _, r := range []result{c, <-crio} {
		out = append(out, r.items...)
		if inv != nil {
			for id, artifact := range r.artifacts {
				inv.addCRI(id, artifact)
			}
		}
	}
	for _, ns := range []string{"k8s.io", "default"} {
		listSource := "ctr -n " + ns + " containers ls"
		base := []string{"--address", "/run/containerd/containerd.sock", "-n", ns, "containers"}
		var ids []string
		s.command(ctx, listSource, "ctr", append(append([]string(nil), base...), "ls", "-q"), func(data []byte, partial bool) (int, bool, error) {
			if partial {
				return 0, false, nil
			}
			ids = runtimeColumns(data, false)
			if len(ids) > runtimeObjectLimit {
				ids = ids[:runtimeObjectLimit]
				return len(ids), true, nil
			}
			return len(ids), false, nil
		})
		for i, id := range ids {
			if !runtimeID(id) || c.ids[id] {
				continue
			}
			if ctx.Err() != nil {
				s.src.HitLimit(listSource+" info", i, "容器清单采集超时")
				break
			}
			source := "ctr -n " + ns + " containers info " + id
			s.command(ctx, source, "ctr", append(append([]string(nil), base...), "info", id), func(data []byte, partial bool) (int, bool, error) {
				if partial {
					return 0, false, nil
				}
				var c ctrArtifact
				if err := decodeRuntimeJSON(data, &c); err != nil {
					return 0, false, err
				}
				name := c.Labels["io.kubernetes.container.name"]
				if name == "" {
					name = id
				}
				out = append(out, runtimeFinding(name, c.Image+" (containerd)", source, c.workload())...)
				return 1, false, nil
			})
		}
	}
	return out
}

func (s RuntimeSources) collectCRICTL(ctx context.Context, socket string, artifacts map[string]criArtifact) (out []model.PersistenceItem, known map[string]bool) {
	known = make(map[string]bool)
	base := []string{"--runtime-endpoint", "unix://" + socket}
	listSource := "crictl ps -a (" + socket + ")"
	var list runtimeList
	s.command(ctx, listSource, "crictl", append(append([]string(nil), base...), "ps", "-a", "-o", "json"), func(data []byte, partial bool) (int, bool, error) {
		if partial {
			return 0, false, nil
		}
		if err := decodeRuntimeJSON(data, &list); err != nil {
			return 0, false, err
		}
		if len(list.Containers) > runtimeObjectLimit {
			list.Containers = list.Containers[:runtimeObjectLimit]
			return len(list.Containers), true, nil
		}
		return len(list.Containers), false, nil
	})
	for i, listed := range list.Containers {
		id := listed.ID
		if !runtimeID(id) {
			continue
		}
		if ctx.Err() != nil {
			s.src.HitLimit(listSource+" inspect", i, "容器清单采集超时")
			break
		}
		source := "crictl inspect " + id + " (" + socket + ")"
		s.command(ctx, source, "crictl", append(append([]string(nil), base...), "inspect", "-o", "json", id), func(data []byte, partial bool) (int, bool, error) {
			if partial {
				return 0, false, nil
			}
			var c criArtifact
			if err := decodeRuntimeJSON(data, &c); err != nil {
				return 0, false, err
			}
			known[id] = c.Info.RuntimeSpec != nil
			artifacts[id] = c
			name := c.Status.Metadata.Name
			if name == "" {
				name = id
			}
			out = append(out, runtimeFinding(name, c.Status.Image.Image+" ("+c.Status.State+")", source, c.workload())...)
			return 1, false, nil
		})
	}
	return out, known
}

func (s RuntimeSources) collectDockerAPI(procs []dockerDaemonProcess) (out []model.PersistenceItem) {
	configSource := "/etc/docker/daemon.json"
	var c dockerAPIConfig
	s.jsonFile(configSource, &c)
	findings := map[string]int{}
	add := func(addr, source string, observed bool) {
		if _, exists := findings[addr]; exists {
			return
		}
		findings[addr] = len(out)
		out = append(out, shared.ScoredPersistence(Category, "Docker TCP", addr, source, dockerEndpointRisk(addr, observed)))
	}
	var unitConfigs []dockerDaemonProcess
	units := []string{"/etc/systemd/system/docker.service", "/usr/lib/systemd/system/docker.service", "/lib/systemd/system/docker.service"}
	for _, dir := range []string{"/etc/systemd/system/docker.service.d", "/run/systemd/system/docker.service.d", "/usr/lib/systemd/system/docker.service.d", "/lib/systemd/system/docker.service.d"} {
		s.entries(dir, 128, func(entry os.DirEntry) {
			if strings.HasSuffix(entry.Name(), ".conf") && entry.Type().IsRegular() {
				units = append(units, filepath.Join(dir, entry.Name()))
			}
		})
	}
	for _, name := range units {
		s.File(name, 128<<10, func(data []byte) (int, error) {
			flags := dockerUnitConfigs(string(data))
			for _, d := range flags {
				unitConfigs = append(unitConfigs, dockerDaemonProcess{source: name, config: d})
			}
			return len(flags), nil
		})
	}
	usesConfig := func(d dockerAPIConfig) bool {
		return d.ConfigFile == "" || filepath.Clean(d.ConfigFile) == configSource
	}
	if c.TLSVerify == nil {
		haveProcess, verify, unverified := false, false, false
		for _, d := range procs {
			if usesConfig(d.config) {
				haveProcess = true
				verify = verify || d.config.verifiesTLS()
				unverified = unverified || !d.config.verifiesTLS()
			}
		}
		if !haveProcess {
			for _, d := range unitConfigs {
				if usesConfig(d.config) && d.config.TLSVerify != nil {
					verify = verify || d.config.verifiesTLS()
					unverified = unverified || !d.config.verifiesTLS()
				}
			}
		}
		if verify && !unverified {
			c.TLSVerify = &verify
		}
	}
	verified := make(map[string]bool)
	ports := make(map[uint64]bool)
	check := func(d dockerAPIConfig, source string) {
		if d.TLSVerify == nil && usesConfig(d) {
			d.TLSVerify = c.TLSVerify
		}
		for _, addr := range d.tcpEndpoints() {
			_, port, _ := net.SplitHostPort(addr)
			if n, err := strconv.ParseUint(port, 10, 16); err == nil {
				ports[n] = true
			}
			if d.verifiesTLS() {
				verified[addr] = true
			} else {
				add(addr, source, false)
			}
		}
	}
	check(c, configSource)
	customConfigs := make(map[string]dockerAPIConfig)
	for _, d := range procs {
		if !usesConfig(d.config) && filepath.IsAbs(d.config.ConfigFile) {
			name := filepath.Clean(d.config.ConfigFile)
			custom, exists := customConfigs[name]
			if !exists {
				s.jsonFile(name, &custom)
				custom.ConfigFile = name
				if custom.TLSVerify == nil {
					custom.TLSVerify = d.config.TLSVerify
				}
				check(custom, name)
				customConfigs[name] = custom
			}
			if d.config.TLSVerify == nil {
				d.config.TLSVerify = custom.TLSVerify
			}
		}
		check(d.config, d.source)
	}
	for _, d := range unitConfigs {
		check(d.config, d.source)
	}
	targets := make(map[string]bool)
	var listeners []struct {
		dockerListener
		source string
	}
	for _, name := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		s.File(name, runtimeFileLimit, func(data []byte) (int, error) {
			list := parseDockerListeners(string(data), binary.NativeEndian.Uint16([]byte{1, 0}) == 1, ports)
			for _, l := range list {
				targets[l.inode] = true
				listeners = append(listeners, struct {
					dockerListener
					source string
				}{l, name})
			}
			return len(list), nil
		})
	}
	if len(listeners) == 0 {
		return out
	}
	owners := s.dockerListenerOwners(targets)
	probeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	suppressed := make(map[int]bool)
	confirmedFindings := make(map[int]bool)
	for _, l := range listeners {
		owner := owners[l.inode]
		attributed := owner.dockerd
		if owner.pid != "" && !attributed {
			continue
		}
		_, port, _ := net.SplitHostPort(l.address)
		if !attributed && port != "2375" && port != "2376" {
			continue
		}
		result := dockerPingNone
		if attributed && s.root == "" {
			source := "Docker /_ping " + l.address
			if probeCtx.Err() != nil {
				s.src.HitLimit(source, 0, "本机监听探测时间上限")
			} else {
				result = probeDockerPing(probeCtx, l.address)
				if result == dockerPingNone {
					s.src.NotFound(source, "未取得可确认认证状态的 Docker /_ping 响应")
				} else {
					s.src.Read(source, 1, string(result))
				}
			}
		}
		configured := l.address
		host, _, _ := net.SplitHostPort(l.address)
		if _, exists := findings[l.address]; !exists && (host == "127.0.0.1" || host == "::1") {
			alias := net.JoinHostPort("localhost", port)
			if _, exists := findings[alias]; exists || verified[alias] {
				configured = alias
			}
		}
		if result == dockerPingMTLS {
			for _, addr := range []string{l.address, configured} {
				if i, exists := findings[addr]; exists {
					suppressed[i] = true
				}
			}
			continue
		}
		confirmed := result == dockerPingHTTP || result == dockerPingTLS
		if !confirmed && (verified[l.address] || verified[configured]) {
			continue
		}
		if !confirmed && !attributed {
			add(l.address, l.source, true)
			continue
		}
		r := dockerEndpointRisk(l.address, true)
		if confirmed {
			r = dockerPingRisk(l.address, result)
		}
		r.Add(0, "监听 socket 归属 dockerd，PID "+owner.pid)
		item := shared.ScoredPersistence(Category, "Docker TCP", l.address, l.source, r)
		if i, exists := findings[configured]; exists {
			if confirmed {
				out[i] = item
				confirmedFindings[i] = true
			} else {
				out[i].RiskReasons = append(out[i].RiskReasons, r.Reasons[len(r.Reasons)-1])
			}
		} else {
			findings[l.address] = len(out)
			out = append(out, item)
		}
	}
	if len(suppressed) != 0 {
		items := out[:0]
		for i, item := range out {
			if !suppressed[i] || confirmedFindings[i] {
				items = append(items, item)
			}
		}
		out = items
	}
	return out
}
