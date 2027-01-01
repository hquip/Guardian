//go:build linux

package container

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"guardian/collector/shared"
	"guardian/model"
)

func (s RuntimeSources) WalkDir(root string, depth int, remaining *int, limited *bool, visit func(string, os.DirEntry) bool) {
	var walk func(string, int)
	walk = func(rel string, level int) {
		name := filepath.Join(root, rel)
		if *remaining == 0 || level > depth {
			*limited = true
			return
		}
		d, err := os.Open(s.Path(name))
		if err != nil {
			s.FileError(name, err)
			return
		}
		defer d.Close()
		for {
			batch, err := d.ReadDir(min(64, *remaining+1))
			if err != nil && err != io.EOF {
				s.FileError(name, err)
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

func (s RuntimeSources) readNamespaces(name string) map[string]string {
	result := make(map[string]string, len(hostNamespaceNames))
	accessErr := false
	for _, ns := range hostNamespaceNames {
		p := filepath.Join(name, ns)
		value, err := os.Readlink(s.Path(p))
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				s.FileError(p, err)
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

func (s RuntimeSources) collectHostContainerArtifacts(inv *RuntimeAttribution) (out []model.PersistenceItem) {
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
				s.FileError(cmdline, err)
			}
		} else {
			raw, err := io.ReadAll(io.LimitReader(data, (128<<10)+1))
			data.Close()
			switch {
			case err != nil && !errors.Is(err, os.ErrNotExist):
				s.FileError(cmdline, err)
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
				s.FileError(cgroup, err)
			}
			return
		}
		raw, err := io.ReadAll(io.LimitReader(data, 65537))
		data.Close()
		switch {
		case err != nil:
			if !errors.Is(err, os.ErrNotExist) {
				s.FileError(cgroup, err)
			}
		case len(raw) > 65536:
			s.src.HitLimit(cgroup, 65536, "字节上限")
		case containerCgroup(string(raw)):
			ns := filepath.Join(root, "ns")
			r := sharedContainerNamespace(host, s.readNamespaces(ns))
			if len(r.Reasons) > 0 {
				out = append(out, shared.ScoredPersistence(Category, "容器进程命名空间", pid, ns, r))
			}
		}
	})
	out = append(out, s.collectDockerAPI(dockerd)...)
	out = append(out, s.collectReleaseAgents(inv)...)
	return out
}

func (s RuntimeSources) collectReleaseAgents(inv *RuntimeAttribution) (out []model.PersistenceItem) {
	const root = "/sys/fs/cgroup"
	const entryLimit = 32768
	remaining := entryLimit
	limited := false
	type agent struct {
		path    string
		groups  map[string]bool
		enabled bool
	}
	agents := map[string]*agent{}
	var notifications []string
	s.WalkDir(root, 32, &remaining, &limited, func(rel string, e os.DirEntry) bool {
		if e.IsDir() {
			return true
		}
		if !e.Type().IsRegular() {
			return false
		}
		dir := filepath.Dir(rel)
		switch e.Name() {
		case "release_agent":
			s.File(filepath.Join(root, rel), 8192, func(data []byte) (int, error) {
				if value := strings.TrimSpace(string(data)); value != "" {
					agents[dir] = &agent{path: value, groups: make(map[string]bool)}
					return 1, nil
				}
				return 0, nil
			})
		case "notify_on_release":
			f, err := s.open(filepath.Join(root, rel))
			if err != nil {
				s.FileError(filepath.Join(root, rel), err)
				return false
			}
			data, err := io.ReadAll(io.LimitReader(f, 17))
			f.Close()
			if err != nil {
				s.FileError(filepath.Join(root, rel), err)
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
				if runtimeCgroupPath.MatchString(group) {
					a.groups[group] = true
				}
				break
			}
			if dir == "." {
				break
			}
			dir = filepath.Dir(dir)
		}
	}
	verify := shared.NewPackageVerifier()
	for dir, a := range agents {
		r := releaseAgentRisk(a.enabled)
		if stockSystemdReleaseAgent(dir, a.path, s.Path, verify, s.src) {
			r = shared.RiskAccumulator{}
			r.Add(0, "systemd 层级使用经软件包校验的系统 release agent")
		}
		if owner := releaseAgentRuntime(a.path, inv.layers); owner != "" {
			r.Add(0, "release_agent 路径关联 "+owner)
		}
		seen := make(map[string]bool)
		for _, group := range SortedRuntimeKeys(a.groups) {
			owner := inv.Owner(cgroupPathContainerID("/" + group))
			if owner == "" {
				owner = group
			}
			if !seen[owner] {
				r.Add(0, "启用 notify_on_release 的关联容器 cgroup（不证明该容器配置了 release_agent）: "+owner)
				seen[owner] = true
			}
			if len(seen) == 3 {
				break
			}
		}
		inv.addMountEvidence(&r, a.path, 0)
		out = append(out, shared.ScoredPersistence(Category, "cgroup release_agent", a.path, filepath.Join(root, dir, "release_agent"), r))
	}
	if limited {
		s.src.HitLimit(root, entryLimit-remaining, "遍历条目或深度上限")
	} else if remaining < entryLimit {
		s.src.Read(root, entryLimit-remaining, "cgroup 遍历条目")
	} else if fi, err := os.Stat(s.Path(root)); err == nil && fi.IsDir() {
		s.src.Read(root, 0, "cgroup 目录为空")
	}
	return out
}

func stockSystemdReleaseAgent(dir, path string, localPath func(string) string, verify shared.PkgFileVerifier, src model.SourceScope) bool {
	target := resolveStockSystemdReleaseAgent(dir, path, localPath)
	if target == "" {
		return false
	}
	info, err := os.Lstat(target)
	if err != nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && verifiedReleaseAgent(info.Mode(), st.Uid, st.Gid, func() shared.PkgFileStatus {
		return verify(target, src)
	})
}

func resolveStockSystemdReleaseAgent(dir, path string, localPath func(string) string) string {
	const usrAgent = "/usr/lib/systemd/systemd-cgroups-agent"
	const libAgent = "/lib/systemd/systemd-cgroups-agent"
	if dir != "systemd" || (path != usrAgent && path != libAgent) {
		return ""
	}
	target := localPath(path)
	real, err := filepath.EvalSymlinks(target)
	if err != nil || (real != localPath(usrAgent) && real != localPath(libAgent)) {
		return ""
	}
	if info, err := os.Lstat(target); err != nil || !info.Mode().IsRegular() {
		return ""
	}
	return real
}

func verifiedReleaseAgent(mode os.FileMode, uid, gid uint32, verify func() shared.PkgFileStatus) bool {
	return mode == 0755 && uid == 0 && gid == 0 && verify() == shared.PkgVerified
}

func (s RuntimeSources) collectHostContainerPersistence(inv *RuntimeAttribution) (out []model.PersistenceItem) {
	references := inv.references()
	check := func(name string) {
		s.File(name, 256<<10, func(data []byte) (int, error) {
			scanner := bufio.NewScanner(bytes.NewReader(data))
			scanner.Buffer(make([]byte, 4096), 256<<10+1)
			line := 0
			hit := 0
			var r shared.RiskAccumulator
			for scanner.Scan() {
				line++
				if hit == 0 {
					r = hostContainerPersistenceRisk(scanner.Text())
					if len(r.Reasons) > 0 {
						hit = line
					}
				}
			}
			where := name
			if hit > 0 {
				where = fmt.Sprintf("%s:%d", name, hit)
			}
			inv.addMountEvidence(&r, name, 15)
			if len(r.Reasons) > 0 && line > 0 {
				addRuntimeReferenceEvidence(&r, data, references)
				out = append(out, shared.ScoredPersistence(Category, "容器关联宿主持久化", "", where, r))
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
		s.WalkDir(dir, 12, &remaining, &dirLimited, func(rel string, e os.DirEntry) bool {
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
		} else if fi, err := os.Stat(s.Path(dir)); err == nil && fi.IsDir() {
			s.src.Read(dir, 0, "目录为空")
		}
	}
	if limited {
		s.src.HitLimit("容器关联宿主持久化", limit-remaining, "遍历条目或深度上限")
	}
	return out
}
