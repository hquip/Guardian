//go:build linux

package container

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

type RuntimeAttribution struct {
	roots         map[string]bool
	layers, names map[string]string
	mounts        []runtimePersistenceMount
	inspected     map[string]bool
}

func NewRuntimeAttribution() *RuntimeAttribution {
	return &RuntimeAttribution{
		roots:  map[string]bool{"/var/lib/docker": true},
		layers: map[string]string{}, names: map[string]string{},
		inspected: map[string]bool{},
	}
}

type runtimePersistenceMount struct{ source, container string }

const runtimeMountLimit = 4096

func (a *RuntimeAttribution) addMount(source, id string) {
	if len(a.mounts) < runtimeMountLimit && filepath.IsAbs(source) {
		a.mounts = append(a.mounts, runtimePersistenceMount{filepath.Clean(source), a.Owner(id)})
	}
}

func (a *RuntimeAttribution) addDockerMounts(c dockerArtifact, inspected bool) {
	seen := make(map[string]bool)
	if inspected {
		a.inspected[c.ID] = true
	}
	for _, mounts := range [][]dockerMountPoint{c.Mounts, slices.Collect(maps.Values(c.MountPoints))} {
		for _, m := range mounts {
			seen[m.Destination] = true
			if m.Type == "bind" && m.RW {
				a.addMount(m.Source, c.ID)
			}
		}
	}
	for _, m := range c.HostConfig.Mounts {
		if !seen[m.Target] && m.Type == "bind" && !m.ReadOnly {
			a.addMount(m.Source, c.ID)
		}
	}
	for _, bind := range c.HostConfig.Binds {
		parts := strings.SplitN(bind, ":", 3)
		if len(parts) >= 2 && !seen[parts[1]] && (len(parts) == 2 || !slices.Contains(strings.Split(parts[2], ","), "ro")) {
			a.addMount(parts[0], c.ID)
		}
	}
}

func (a *RuntimeAttribution) addOfflineDockerMounts(s RuntimeSources) {
	for _, root := range SortedRuntimeKeys(a.roots) {
		dir := filepath.Join(root, "containers")
		s.entries(dir, runtimeObjectLimit, func(e os.DirEntry) {
			id := e.Name()
			if !e.IsDir() || a.inspected[id] || !runtimeID(id) || len(a.mounts) == runtimeMountLimit {
				return
			}
			var c dockerArtifact
			s.jsonFile(filepath.Join(dir, id, "config.v2.json"), &c)
			c.ID = id
			s.jsonFile(filepath.Join(dir, id, "hostconfig.json"), &c.HostConfig)
			a.addDocker(c)
			a.addDockerMounts(c, false)
		})
	}
}

func (a *RuntimeAttribution) addCRI(id string, c criArtifact) {
	a.names[id] = c.Status.Metadata.Name
	seen := make(map[string]bool)
	for _, m := range c.Status.Mounts {
		if m.Readonly != nil {
			seen[m.ContainerPath] = true
			if !*m.Readonly && !generatedRuntimeMount(m.HostPath) {
				a.addMount(m.HostPath, id)
			}
		}
	}
	if c.Info.RuntimeSpec != nil {
		for _, m := range c.Info.RuntimeSpec.Mounts {
			if !seen[m.Destination] && (m.Type == "bind" || slices.Contains(m.Options, "bind") || slices.Contains(m.Options, "rbind")) &&
				!slices.Contains(m.Options, "ro") && !generatedRuntimeMount(m.Source) {
				a.addMount(m.Source, id)
			}
		}
	}
}

func (a *RuntimeAttribution) finalizeMounts(scope model.SourceScope) {
	if len(a.mounts) == runtimeMountLimit {
		scope.HitLimit("容器宿主机挂载", runtimeMountLimit, "挂载条目上限")
	}
	slices.SortFunc(a.mounts, func(a, b runtimePersistenceMount) int {
		if c := strings.Compare(a.container, b.container); c != 0 {
			return c
		}
		return strings.Compare(a.source, b.source)
	})
	a.mounts = slices.Compact(a.mounts)
}

func (a *RuntimeAttribution) addMountEvidence(r *shared.RiskAccumulator, name string, score int) {
	if !filepath.IsAbs(name) {
		return
	}
	name = filepath.Clean(name)
	matches := 0
	for _, m := range a.mounts {
		if name == m.source || strings.HasPrefix(name, strings.TrimSuffix(m.source, "/")+"/") {
			r.Add(score, "容器 "+m.container+" 的可写绑定挂载覆盖此路径（不证明该容器写入）: "+m.source)
			score = 0
			matches++
			if matches == 3 {
				break
			}
		}
	}
}

func (a *RuntimeAttribution) references() map[string]string {
	refs := make(map[string]string)
	add := func(key, owner string) {
		if current, exists := refs[key]; !exists || current == owner {
			refs[key] = owner
		} else {
			refs[key] = ""
		}
	}
	for id := range a.names {
		if len(id) >= 12 {
			add(id, a.Owner(id))
			add(id[:12], a.Owner(id))
		}
	}
	for layer, owner := range a.layers {
		if owner != "" {
			add(filepath.Base(layer), owner)
		}
	}
	return refs
}

func addRuntimeReferenceEvidence(r *shared.RiskAccumulator, data []byte, refs map[string]string) {
	seen := make(map[string]bool)
	for _, token := range runtimeReferenceToken.FindAll(data, -1) {
		if owner := refs[string(token)]; owner != "" && !seen[owner] {
			r.Add(0, "文件内容引用关联容器或 overlay2 层（不证明写入者）: "+owner)
			seen[owner] = true
			if len(seen) == 3 {
				break
			}
		}
	}
}

func SortedRuntimeKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func (a *RuntimeAttribution) Owner(id string) string {
	if name := a.names[id]; name != "" {
		return name + " (" + id[:min(len(id), 12)] + ")"
	}
	return id
}

func (a *RuntimeAttribution) rememberDockerName(id, name string) {
	name = strings.TrimPrefix(name, "/")
	if shared.IsCloudAccessKey(name) {
		name = ""
	}
	if a.names[id] == "" {
		a.names[id] = name
	}
}

func (a *RuntimeAttribution) addDocker(c dockerArtifact) {
	a.rememberDockerName(c.ID, c.Name)
	if layer := overlayLayerUpperDir(c.GraphDriver.Data.UpperDir); layer != "" {
		a.layers[layer] = a.Owner(c.ID)
		a.roots[filepath.Dir(filepath.Dir(layer))] = true
	}
}

func IsLocalUnixEndpoint(endpoint string) bool {
	absolute, ok := strings.CutPrefix(endpoint, "unix://")
	return ok && filepath.IsAbs(absolute) && !strings.ContainsAny(absolute, "\r\n\x00?#")
}

func (s RuntimeSources) LocalDockerHost(ctx context.Context) string {
	host := os.Getenv("DOCKER_HOST")
	explicit := host != "" || os.Getenv("DOCKER_CONTEXT") != ""
	if os.Getenv("DOCKER_CONTEXT") != "" || host == "" {
		s.command(ctx, "docker context inspect", "docker", []string{"context", "inspect", "--format", "{{.Endpoints.docker.Host}}"}, func(data []byte, partial bool) (int, bool, error) {
			if !partial {
				host = strings.TrimSpace(string(data))
			}
			return 1, false, nil
		})
	}
	if IsLocalUnixEndpoint(host) {
		if !explicit && (host == "unix:///var/run/docker.sock" || host == "unix:///run/docker.sock") {
			systemSocket, err := os.Stat(s.Path(strings.TrimPrefix(host, "unix://")))
			if errors.Is(err, os.ErrNotExist) || err == nil && systemSocket.Mode()&os.ModeSocket == 0 {
				rootless := filepath.Join("/run/user", strconv.Itoa(os.Getuid()), "docker.sock")
				if fi, err := os.Stat(s.Path(rootless)); err == nil && fi.Mode()&os.ModeSocket != 0 {
					return "unix://" + rootless
				} else if err != nil {
					s.FileError(rootless, err)
				}
			}
		}
		return host
	}
	return ""
}

func (s RuntimeSources) completeDockerAttribution(a *RuntimeAttribution) {
	const proc = "/proc"
	s.entriesFor(proc, "overlay2 /proc", 32768, func(entry os.DirEntry) {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid < 1 || !entry.IsDir() {
			return
		}
		dir := filepath.Join(proc, entry.Name())
		id := s.ReadProcessContainerID(filepath.Join(dir, "cgroup"))
		if id == "" {
			return
		}
		s.File(filepath.Join(dir, "mountinfo"), runtimeFileLimit, func(data []byte) (int, error) {
			layer := mountInfoOverlayLayer(string(data))
			if layer == "" {
				return 0, nil
			}
			root := filepath.Dir(filepath.Dir(layer))
			if _, known := a.names[id]; !known {
				var c dockerArtifact
				s.jsonFile(filepath.Join(root, "containers", id, "config.v2.json"), &c)
				a.rememberDockerName(id, c.Name)
			}
			if _, exists := a.layers[layer]; !exists {
				a.layers[layer] = a.Owner(id)
			}
			a.roots[root] = true
			return 1, nil
		})
	})
	for _, root := range SortedRuntimeKeys(a.roots) {
		s.readDockerLayerDB(a, root)
	}
}

func (s RuntimeSources) ReadProcessContainerID(name string) (id string) {
	s.File(name, 65536, func(data []byte) (int, error) {
		id = processContainerID(string(data))
		if id == "" {
			return 0, nil
		}
		return 1, nil
	})
	return id
}

func (s RuntimeSources) readDockerLayerDB(a *RuntimeAttribution, root string) {
	db := filepath.Join(root, "image/overlay2/layerdb/mounts")
	overlay := filepath.Join(root, "overlay2")
	attributed := false
	s.entries(db, runtimeObjectLimit, func(entry os.DirEntry) {
		id := entry.Name()
		if !entry.IsDir() || !runtimeID(id) {
			return
		}
		s.File(filepath.Join(db, id, "mount-id"), 256, func(data []byte) (int, error) {
			layer := strings.TrimSpace(string(data))
			if !runtimeID(layer) {
				return 0, errors.New("无效 overlay2 mount-id")
			}
			if _, known := a.names[id]; !known {
				var c dockerArtifact
				s.jsonFile(filepath.Join(root, "containers", id, "config.v2.json"), &c)
				a.rememberDockerName(id, c.Name)
			}
			a.layers[filepath.Join(overlay, layer)] = a.Owner(id)
			attributed = true
			return 1, nil
		})
	})
	if attributed {
		return
	}
	s.entries(overlay, runtimeObjectLimit, func(entry os.DirEntry) {
		if !entry.IsDir() || strings.HasSuffix(entry.Name(), "-init") {
			return
		}
		layer := filepath.Join(overlay, entry.Name())
		if _, known := a.layers[layer]; known {
			return
		}
		work := filepath.Join(layer, "work")
		if info, err := os.Lstat(s.Path(work)); err == nil && info.IsDir() {
			a.layers[layer] = ""
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			s.FileError(work, err)
		}
	})
}

func (s RuntimeSources) DockerAttribution() *RuntimeAttribution {
	inv := NewRuntimeAttribution()
	s.collectDockerRuntime(inv, false)
	s.completeDockerAttribution(inv)
	return inv
}

func (a *RuntimeAttribution) Layers() map[string]string { return a.layers }

func (a *RuntimeAttribution) SetName(id, name string) { a.names[id] = name }
