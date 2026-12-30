//go:build linux

package cloud

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"guardian/collector/container"
	"guardian/collector/shared"
	"guardian/model"
)

const (
	cloudEnvMaxBytes  = 1024 * 1024
	cloudEnvMaxHits   = 200
	cloudContainerMax = 256
)

type cloudRuntime struct{ container.RuntimeSources }

func CollectEnvironment() []model.PersistenceItem {
	s := cloudRuntime{container.NewRuntimeSources(shared.SourceFor(model.DimPersistence, PartEnvironment), "")}
	inv := s.DockerAttribution()
	out := collectCloudContainerEnv(inv, cloudEnvMaxHits)
	out = append(out, collectCloudProcEnv("/proc", cloudEnvMaxHits, inv)...)
	return append(out, s.collectCloudOverlay(inv.Layers(), cloudEnvMaxHits)...)
}

func cloudEnvItem(name, source string, keys []string) model.PersistenceItem {
	reason := "检测到疑似云凭据环境变量（T1552.001），仅列变量名"
	return shared.BumpPersistence(shared.NewPersistItem(PartEnvironment, name, strings.Join(keys, ", "), source, ""), 65, reason)
}

func (s cloudRuntime) collectCloudOverlay(layers map[string]string, maxHits int) (out []model.PersistenceItem) {
	const entryLimit = 16384
	remaining, limited := entryLimit, false
	for _, layer := range container.SortedRuntimeKeys(layers) {
		if shared.ScanAborted() || len(out) >= maxHits || remaining == 0 {
			s.Scope().HitLimit("overlay2 云凭据", len(out), "容器可写层遍历达到上限")
			return out
		}
		diff := filepath.Join(layer, "diff")
		fi, err := os.Lstat(s.Path(diff))
		if err != nil {
			s.FileError(diff, err)
			continue
		}
		if !fi.IsDir() {
			s.Scope().NotFound(diff, "overlay2 diff 不是普通目录")
			continue
		}
		before := remaining
		s.WalkDir(diff, 16, &remaining, &limited, func(rel string, entry os.DirEntry) bool {
			if shared.ScanAborted() || len(out) >= maxHits {
				limited = true
				return false
			}
			if entry.IsDir() {
				return true
			}
			if !entry.Type().IsRegular() || !cloudOverlayFile(rel) {
				return false
			}
			location := filepath.Join(diff, rel)
			s.File(location, 256<<10, func(data []byte) (int, error) {
				keys := parseCloudOverlayFile(rel, data)
				if len(keys) != 0 {
					owner := layers[layer]
					if owner == "" {
						owner = "未确定容器（overlay2 层 " + filepath.Base(layer) + "）"
					}
					item := shared.NewPersistItem(PartEnvironment, "容器可写层凭据 / "+owner, strings.Join(keys, ", "), location, "")
					out = append(out, shared.BumpPersistence(item, 65, "容器可写层文件包含疑似凭据（T1552.001），不显示凭据值"))
				}
				return len(keys), nil
			})
			return false
		})
		if before > remaining {
			s.Scope().Read(diff, before-remaining, "容器可写层目录条目")
		}
	}
	if limited {
		s.Scope().HitLimit("overlay2 云凭据", entryLimit-remaining, "遍历条目或深度上限")
	}
	return out
}

func collectCloudProcEnv(root string, maxHits int, inv *container.RuntimeAttribution) []model.PersistenceItem {
	scope := shared.SourceFor(model.DimPersistence, PartEnvironment)
	entries, err := os.ReadDir(root)
	if err != nil {
		recordCloudFileError(scope, root, err, "无法枚举进程")
		return nil
	}
	var out []model.PersistenceItem
	for _, entry := range entries {
		pid := entry.Name()
		if !entry.IsDir() || !shared.IsAllDigitsStr(pid) {
			continue
		}
		if shared.ScanAborted() {
			break
		}
		if len(out) >= maxHits {
			scope.HitLimit(root, len(out), "进程环境命中达到上限")
			return out
		}
		path := filepath.Join(root, pid, "environ")
		f, err := os.Open(path)
		if err != nil {
			recordCloudFileError(scope, path, err, "无法打开进程环境")
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(f, cloudEnvMaxBytes+1))
		f.Close()
		if err != nil {
			recordCloudFileError(scope, path, err, "无法读取进程环境")
			continue
		}
		clipped := len(raw) > cloudEnvMaxBytes
		if clipped {
			raw = raw[:bytes.LastIndexByte(raw[:cloudEnvMaxBytes], 0)+1]
		}
		keys := parseCloudProcEnv(raw)
		if clipped {
			scope.HitLimit(path, len(keys), "进程环境字节数达到上限")
		} else {
			scope.Read(path, len(keys), "")
		}
		if len(keys) == 0 {
			continue
		}
		name := "PID " + pid
		if f, err := os.Open(filepath.Join(root, pid, "comm")); err == nil {
			data, err := io.ReadAll(io.LimitReader(f, 256))
			f.Close()
			if comm := strings.TrimSpace(string(data)); err == nil && comm != "" {
				name += " (" + comm + ")"
			}
		}
		if id := (cloudRuntime{container.NewRuntimeSources(scope, "")}).ReadProcessContainerID(filepath.Join(root, pid, "cgroup")); id != "" {
			name += " / 容器: " + inv.Owner(id)
		}
		out = append(out, cloudEnvItem(name, path, keys))
	}
	scope.Read(root, len(out), "已枚举进程")
	return out
}

var cloudContainerID = regexp.MustCompile(`^[0-9a-fA-F]{12,64}$`)

type cloudCommandBuffer struct {
	bytes.Buffer
	clipped bool
}

func (b *cloudCommandBuffer) Write(p []byte) (int, error) {
	room := cloudEnvMaxBytes - b.Len()
	if len(p) > room {
		b.clipped = true
		b.Buffer.Write(p[:room])
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

func runCloudContainerCommand(ctx context.Context, bin string, args ...string) ([]byte, bool, error) {
	var buf cloudCommandBuffer
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), "DOCKER_CONTEXT=")
	cmd.Stdout = &buf
	err := cmd.Run()
	return buf.Bytes(), buf.clipped, err
}

func collectCloudContainerEnv(inv *container.RuntimeAttribution, maxHits int) []model.PersistenceItem {
	scope := shared.SourceFor(model.DimPersistence, PartEnvironment)
	var out []model.PersistenceItem
	found := false
	for _, runtime := range []string{"docker", "crictl"} {
		bin, err := exec.LookPath(runtime)
		if err != nil {
			continue
		}
		found = true
		var endpoints []string
		if runtime == "docker" {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			endpoint := (cloudRuntime{container.NewRuntimeSources(scope, "")}).LocalDockerHost(ctx)
			cancel()
			if endpoint != "" {
				endpoints = []string{endpoint}
			}
		} else {
			endpoints = (cloudRuntime{container.NewRuntimeSources(scope, "")}).configuredCloudCRIEndpoints()
		}
		if len(endpoints) == 0 {
			scope.NotFound(runtime, "未确认本机运行时 Unix socket")
			continue
		}
		out = append(out, scanCloudContainerEndpoints(scope, runtime, bin, endpoints, maxHits-len(out), inv)...)
		if shared.ScanAborted() {
			break
		}
	}
	if !found {
		scope.MissingDep("docker / crictl", "均未安装，无法检查容器环境")
	}
	return out
}

func (s cloudRuntime) configuredCloudCRIEndpoints() []string {
	var paths []string
	add := func(endpoint string) {
		if container.IsLocalUnixEndpoint(endpoint) {
			paths = append(paths, strings.TrimPrefix(endpoint, "unix://"))
		}
	}
	add(os.Getenv("CONTAINER_RUNTIME_ENDPOINT"))
	s.File("/etc/crictl.yaml", 64<<10, func(data []byte) (int, error) {
		for _, line := range strings.Split(string(data), "\n") {
			key, value, ok := shared.YAMLPair(strings.TrimSpace(shared.YAMLWithoutComment(line)), false)
			if ok && strings.Trim(key, `"'`) == "runtime-endpoint" {
				add(strings.Trim(value, `"'`))
				return 1, nil
			}
		}
		return 0, nil
	})
	paths = append(paths, "/run/containerd/containerd.sock", "/run/crio/crio.sock",
		"/var/run/containerd/containerd.sock", "/var/run/crio/crio.sock")
	return s.cloudCRIEndpoints(paths...)
}

func (s cloudRuntime) cloudCRIEndpoints(paths ...string) []string {
	var endpoints []string
	var sockets []os.FileInfo
	for _, path := range paths {
		info, err := os.Stat(s.Path(path))
		if err != nil {
			s.FileError(path, err)
			continue
		}
		if info.Mode()&os.ModeSocket == 0 {
			s.Scope().NotFound(path, "路径不是 Unix socket")
			continue
		}
		s.Scope().Read(path, 1, "本机 CRI Unix socket")
		duplicate := false
		for _, socket := range sockets {
			if os.SameFile(info, socket) {
				duplicate = true
				break
			}
		}
		if !duplicate {
			sockets = append(sockets, info)
			endpoints = append(endpoints, "unix://"+path)
		}
	}
	return endpoints
}

func scanCloudContainerEndpoints(scope model.SourceScope, runtime, bin string, endpoints []string, maxHits int, inv *container.RuntimeAttribution) []model.PersistenceItem {
	var out []model.PersistenceItem
	seen := make(map[string]bool)
	for _, endpoint := range endpoints {
		if shared.ScanAborted() {
			break
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		out = append(out, scanCloudContainerRuntime(ctx, scope, runtime, bin, endpoint, seen, maxHits-len(out), inv)...)
		cancel()
	}
	return out
}

func scanCloudContainerRuntime(ctx context.Context, scope model.SourceScope, runtime, bin, endpoint string, seen map[string]bool, maxHits int, inv *container.RuntimeAttribution) []model.PersistenceItem {
	label := runtime
	var prefix []string
	if endpoint != "" {
		label += " " + endpoint
		prefix = []string{"--runtime-endpoint", endpoint}
		if runtime == "docker" {
			prefix[0] = "--host"
		}
	}
	listArgs := []string{"ps", "-a", "-q"}
	if runtime == "docker" {
		listArgs = []string{"ps", "-aq", "--no-trunc"}
	}
	list, clipped, err := runCloudContainerCommand(ctx, bin, append(prefix, listArgs...)...)
	switch {
	case ctx.Err() != nil || clipped:
		scope.HitLimit(label, 0, "容器列表达到时间或字节上限")
		return nil
	case errors.Is(err, os.ErrPermission):
		scope.NoPermission(label, "无法执行容器运行时命令")
		return nil
	case err != nil:
		scope.MissingDep(label, "无法访问容器运行时，检查运行状态与权限")
		return nil
	}
	ids := strings.Fields(string(list))
	var out []model.PersistenceItem
	var inspected int
	var attempted int
	for _, id := range ids {
		if shared.ScanAborted() {
			return out
		}
		if seen[id] || !cloudContainerID.MatchString(id) {
			continue
		}
		if len(out) >= maxHits || attempted >= cloudContainerMax || ctx.Err() != nil {
			scope.HitLimit(label, len(out), "容器检查达到数量或时间上限")
			return out
		}
		attempted++
		args := []string{"inspect", id}
		if runtime == "docker" {
			args = []string{"inspect", "--type", "container", "--format",
				`[{"Name":{{json .Name}},"Config":{"Env":{{json .Config.Env}}}}]`, id}
		}
		source := label + ":" + id
		raw, clipped, err := runCloudContainerCommand(ctx, bin, append(prefix, args...)...)
		if clipped || ctx.Err() != nil {
			scope.HitLimit(source, 0, "容器检查达到时间或字节上限")
			continue
		}
		if err != nil {
			recordCloudFileError(scope, source, err, "无法检查容器")
			continue
		}
		name, keys, err := parseCloudContainerEnv(runtime, raw)
		if err != nil {
			scope.NotFound(source, "容器检查结果无可解析的环境数据")
			continue
		}
		seen[id] = true
		if name != "" && !shared.IsCloudAccessKey(name) {
			inv.SetName(id, name)
		}
		inspected++
		scope.Read(source, len(keys), "")
		if len(keys) > 0 {
			if name == "" || shared.IsCloudAccessKey(name) {
				name = id
			}
			out = append(out, cloudEnvItem(name, source, keys))
		}
	}
	scope.Read(label, inspected, "成功检查的容器数")
	return out
}
