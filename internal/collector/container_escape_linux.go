//go:build linux

package collector

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

func (s runtimeSources) walkRuntimeDir(root string, depth int, remaining *int, limited *bool, visit func(string, os.DirEntry) bool) {
	var walk func(string, int)
	walk = func(rel string, level int) {
		name := filepath.Join(root, rel)
		if *remaining == 0 || level > depth {
			*limited = true
			return
		}
		d, err := os.Open(s.path(name))
		if err != nil {
			s.fileError(name, err)
			return
		}
		defer d.Close()
		for {
			batch, err := d.ReadDir(min(64, *remaining+1))
			if err != nil && err != io.EOF {
				s.fileError(name, err)
				return
			}
			for _, e := range batch {
				if *remaining == 0 {
					*limited = true
					return
				}
				*remaining--
				p := filepath.Join(rel, e.Name())
				if visit(p, e) && e.IsDir() {
					walk(p, level+1)
				}
			}
			if err == io.EOF {
				return
			}
		}
	}
	walk("", 0)
}

func (s runtimeSources) readNamespaces(name string) map[string]string {
	result := make(map[string]string, len(hostNamespaceNames))
	accessErr := false
	for _, ns := range hostNamespaceNames {
		p := filepath.Join(name, ns)
		value, err := os.Readlink(s.path(p))
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				s.fileError(p, err)
				accessErr = true
			}
			continue
		}
		if strings.Contains(value, ":[") {
			result[ns] = value
		}
	}
	if len(result) == 0 && !accessErr {
		s.src.NotFound(name, "命名空间不可见或进程已退出")
	} else if len(result) > 0 {
		s.src.Read(name, len(result), "PID 1 为当前可见参考")
	}
	return result
}

type dockerDaemonProcess struct {
	source string
	config dockerAPIConfig
}

func (s runtimeSources) collectHostContainerArtifacts(layers map[string]string) (out []PersistenceItem) {
	const processLimit = 32768
	var dockerd []dockerDaemonProcess
	host := s.readNamespaces("/proc/1/ns")
	s.entries("/proc", processLimit, func(entry os.DirEntry) {
		pid := entry.Name()
		number, err := strconv.Atoi(pid)
		if err != nil || number <= 0 || !entry.IsDir() {
			return
		}
		root := filepath.Join("/proc", pid)
		cmdline := filepath.Join(root, "cmdline")
		data, err := s.open(cmdline)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				s.fileError(cmdline, err)
			}
		} else {
			raw, err := io.ReadAll(io.LimitReader(data, (128<<10)+1))
			data.Close()
			switch {
			case err != nil && !errors.Is(err, os.ErrNotExist):
				s.fileError(cmdline, err)
			case len(raw) > 128<<10:
				s.src.HitLimit(cmdline, 128<<10, "字节上限")
			case len(raw) > 0:
				args := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
				if filepath.Base(args[0]) == "dockerd" {
					s.src.Read(cmdline, 1, "dockerd")
					dockerd = append(dockerd, dockerDaemonProcess{cmdline, dockerAPIFlags(args[1:])})
				}
			}
		}
		if number == 1 || len(host) == 0 {
			return
		}
		cgroup := filepath.Join(root, "cgroup")
		data, err = s.open(cgroup)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				s.fileError(cgroup, err)
			}
			return
		}
		raw, err := io.ReadAll(io.LimitReader(data, 65537))
		data.Close()
		switch {
		case err != nil:
			if !errors.Is(err, os.ErrNotExist) {
				s.fileError(cgroup, err)
			}
		case len(raw) > 65536:
			s.src.HitLimit(cgroup, 65536, "字节上限")
		case containerCgroup(string(raw)):
			ns := filepath.Join(root, "ns")
			r := sharedContainerNamespace(host, s.readNamespaces(ns))
			if len(r.reasons) > 0 {
				out = append(out, newPersist(containerCategory, "容器进程命名空间", pid, ns, r))
			}
		}
	})
	out = append(out, s.collectDockerAPI(dockerd)...)
	out = append(out, s.collectReleaseAgents(layers)...)
	return out
}

func (s runtimeSources) collectReleaseAgents(layers map[string]string) (out []PersistenceItem) {
	const root = "/sys/fs/cgroup"
	const entryLimit = 32768
	remaining := entryLimit
	limited := false
	type agent struct {
		path, cgroup string
		enabled      bool
	}
	agents := map[string]*agent{}
	var notifications []string
	s.walkRuntimeDir(root, 32, &remaining, &limited, func(rel string, e os.DirEntry) bool {
		if e.IsDir() {
			return true
		}
		if !e.Type().IsRegular() {
			return false
		}
		dir := filepath.Dir(rel)
		switch e.Name() {
		case "release_agent":
			s.file(filepath.Join(root, rel), 8192, func(data []byte) (int, error) {
				if value := strings.TrimSpace(string(data)); value != "" {
					agents[dir] = &agent{path: value}
					return 1, nil
				}
				return 0, nil
			})
		case "notify_on_release":
			f, err := s.open(filepath.Join(root, rel))
			if err != nil {
				s.fileError(filepath.Join(root, rel), err)
				return false
			}
			data, err := io.ReadAll(io.LimitReader(f, 17))
			f.Close()
			if err != nil {
				s.fileError(filepath.Join(root, rel), err)
				return false
			}
			if len(data) > 16 {
				s.src.HitLimit(filepath.Join(root, rel), 16, "字节上限")
			} else if string(bytes.TrimSpace(data)) == "1" {
				notifications = append(notifications, dir)
			}
		}
		return false
	})
	for _, dir := range notifications {
		group := dir
		for {
			if a := agents[dir]; a != nil {
				a.enabled = true
				if runtimeCgroupPath.MatchString(group) && (a.cgroup == "" || group < a.cgroup) {
					a.cgroup = group
				}
				break
			}
			if dir == "." {
				break
			}
			dir = filepath.Dir(dir)
		}
	}
	for dir, a := range agents {
		r := releaseAgentRisk(a.enabled)
		if owner := releaseAgentRuntime(a.path, layers); owner != "" {
			r.add(0, "release_agent 路径关联 "+owner)
		}
		if a.cgroup != "" {
			r.add(0, "启用 notify_on_release 的容器 cgroup: "+a.cgroup)
		}
		out = append(out, newPersist(containerCategory, "cgroup release_agent", a.path, filepath.Join(root, dir, "release_agent"), r))
	}
	if limited {
		s.src.HitLimit(root, entryLimit-remaining, "遍历条目或深度上限")
	} else if remaining < entryLimit {
		s.src.Read(root, entryLimit-remaining, "cgroup 遍历条目")
	} else if fi, err := os.Stat(s.path(root)); err == nil && fi.IsDir() {
		s.src.Read(root, 0, "cgroup 目录为空")
	}
	return out
}

func (s runtimeSources) collectHostContainerPersistence() (out []PersistenceItem) {
	mounts := s.dockerHostPersistenceMounts()
	check := func(name string) {
		s.file(name, 256<<10, func(data []byte) (int, error) {
			scanner := bufio.NewScanner(bytes.NewReader(data))
			scanner.Buffer(make([]byte, 4096), 256<<10+1)
			line := 0
			hit := 0
			var r riskAccumulator
			for scanner.Scan() {
				line++
				if hit == 0 {
					r = hostContainerPersistenceRisk(scanner.Text())
					if len(r.reasons) > 0 {
						hit = line
					}
				}
			}
			where := name
			if hit > 0 {
				where = fmt.Sprintf("%s:%d", name, hit)
			}
			matches := 0
			for _, m := range mounts {
				if name == m.source || strings.HasPrefix(name, strings.TrimSuffix(m.source, "/")+"/") {
					score := 0
					if matches == 0 {
						score = 15
					}
					r.add(score, "Docker 容器 "+m.container+" 的可写挂载覆盖此路径（不证明该容器写入）: "+m.source)
					matches++
					if matches == 3 {
						break
					}
				}
			}
			if len(r.reasons) > 0 && line > 0 {
				out = append(out, newPersist(containerCategory, "容器关联宿主持久化", "", where, r))
			}
			return line, scanner.Err()
		})
	}
	for _, file := range []string{"/etc/crontab", "/root/.ssh/authorized_keys", "/root/.ssh/authorized_keys2"} {
		check(file)
	}
	const limit = 8192
	remaining := limit
	limited := false
	for _, dir := range []string{"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron", "/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/home"} {
		before := remaining
		dirLimited := false
		s.walkRuntimeDir(dir, 12, &remaining, &dirLimited, func(rel string, e os.DirEntry) bool {
			if dir == "/home" {
				if e.IsDir() && !strings.ContainsRune(rel, '/') {
					check(filepath.Join(dir, rel, ".ssh/authorized_keys"))
				}
				return false
			}
			if e.Type().IsRegular() {
				check(filepath.Join(dir, rel))
			}
			return true
		})
		if dirLimited {
			limited = true
			s.src.HitLimit(dir, before-remaining, "遍历条目或深度上限")
		} else if before > remaining {
			s.src.Read(dir, before-remaining, "目录条目")
		} else if fi, err := os.Stat(s.path(dir)); err == nil && fi.IsDir() {
			s.src.Read(dir, 0, "目录为空")
		}
	}
	if limited {
		s.src.HitLimit("容器关联宿主持久化", limit-remaining, "遍历条目或深度上限")
	}
	return out
}

type dockerPersistenceMount struct{ source, container string }

func (s runtimeSources) dockerHostPersistenceMounts() (mounts []dockerPersistenceMount) {
	const root = "/var/lib/docker/containers"
	const limit = 4096
	s.entries(root, runtimeObjectLimit, func(e os.DirEntry) {
		if !e.IsDir() || len(mounts) == limit {
			return
		}
		dir := filepath.Join(root, e.Name())
		var c dockerArtifact
		s.jsonFile(filepath.Join(dir, "config.v2.json"), &c)
		var h dockerHostConfig
		s.jsonFile(filepath.Join(dir, "hostconfig.json"), &h)
		name := strings.TrimPrefix(c.Name, "/")
		if name == "" {
			name = e.Name()
		}
		add := func(p string) {
			if len(mounts) < limit && filepath.IsAbs(p) {
				mounts = append(mounts, dockerPersistenceMount{filepath.Clean(p), name})
			}
		}
		seen := map[string]bool{}
		for _, m := range c.MountPoints {
			seen[m.Destination] = true
			if m.Type == "bind" && m.RW {
				add(m.Source)
			}
		}
		for _, m := range h.Mounts {
			if !seen[m.Target] && m.Type == "bind" && !m.ReadOnly {
				add(m.Source)
			}
		}
		for _, bind := range h.Binds {
			parts := strings.SplitN(bind, ":", 3)
			if len(parts) >= 2 && !seen[parts[1]] && (len(parts) == 2 || !slices.Contains(strings.Split(parts[2], ","), "ro")) {
				add(parts[0])
			}
		}
	})
	if len(mounts) == limit {
		s.src.HitLimit("Docker 宿主持久化挂载", limit, "挂载条目上限")
	}
	slices.SortFunc(mounts, func(a, b dockerPersistenceMount) int {
		if c := strings.Compare(a.container, b.container); c != 0 {
			return c
		}
		return strings.Compare(a.source, b.source)
	})
	return slices.Compact(mounts)
}
