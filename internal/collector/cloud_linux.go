//go:build linux

package collector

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
)

const (
	cloudEnvMaxBytes  = 1024 * 1024
	cloudEnvMaxHits   = 200
	cloudContainerMax = 256
)

func collectCloudEnvironment() []PersistenceItem {
	out := collectCloudProcEnv("/proc", cloudEnvMaxHits)
	return append(out, collectCloudContainerEnv(cloudEnvMaxHits)...)
}

func cloudEnvItem(name, source string, keys []string) PersistenceItem {
	reason := "检测到疑似云凭据环境变量（T1552.001），仅列变量名"
	return bump(newPersistItem(partCloudEnv, name, strings.Join(keys, ", "), source, ""), 65, reason)
}

func collectCloudProcEnv(root string, maxHits int) []PersistenceItem {
	scope := SourceFor(DimPersistence, partCloudEnv)
	entries, err := os.ReadDir(root)
	if err != nil {
		recordCloudFileError(scope, root, err, "无法枚举进程")
		return nil
	}
	var out []PersistenceItem
	for _, entry := range entries {
		pid := entry.Name()
		if !entry.IsDir() || !isAllDigitsStr(pid) {
			continue
		}
		if ScanAborted() {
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
	cmd.Stdout = &buf
	err := cmd.Run()
	return buf.Bytes(), buf.clipped, err
}

func collectCloudContainerEnv(maxHits int) []PersistenceItem {
	scope := SourceFor(DimPersistence, partCloudEnv)
	var out []PersistenceItem
	found := false
	for _, runtime := range []string{"docker", "crictl"} {
		bin, err := exec.LookPath(runtime)
		if err != nil {
			continue
		}
		found = true
		endpoints := []string{""}
		if runtime == "crictl" {
			endpoints = append(endpoints, cloudCRIEndpoints(
				"/run/containerd/containerd.sock", "/run/crio/crio.sock",
				"/var/run/containerd/containerd.sock", "/var/run/crio/crio.sock")...)
		}
		out = append(out, scanCloudContainerEndpoints(scope, runtime, bin, endpoints, maxHits-len(out))...)
		if ScanAborted() {
			break
		}
	}
	if !found {
		scope.MissingDep("docker / crictl", "均未安装，无法检查容器环境")
	}
	return out
}

func cloudCRIEndpoints(paths ...string) []string {
	var endpoints []string
	var sockets []os.FileInfo
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil || info.Mode()&os.ModeSocket == 0 {
			continue
		}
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

func scanCloudContainerEndpoints(scope SourceScope, runtime, bin string, endpoints []string, maxHits int) []PersistenceItem {
	var out []PersistenceItem
	seen := make(map[string]bool)
	for _, endpoint := range endpoints {
		if ScanAborted() {
			break
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		out = append(out, scanCloudContainerRuntime(ctx, scope, runtime, bin, endpoint, seen, maxHits-len(out))...)
		cancel()
	}
	return out
}

func scanCloudContainerRuntime(ctx context.Context, scope SourceScope, runtime, bin, endpoint string, seen map[string]bool, maxHits int) []PersistenceItem {
	label := runtime
	var prefix []string
	if endpoint != "" {
		label += " " + endpoint
		prefix = []string{"--runtime-endpoint", endpoint}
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
	var out []PersistenceItem
	var inspected int
	var attempted int
	for _, id := range ids {
		if ScanAborted() {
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
		inspected++
		scope.Read(source, len(keys), "")
		if len(keys) > 0 {
			if name == "" || cloudAKPattern.MatchString(name) {
				name = id
			}
			out = append(out, cloudEnvItem(name, source, keys))
		}
	}
	scope.Read(label, inspected, "成功检查的容器数")
	return out
}
