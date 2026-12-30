//go:build linux

package collector

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

func kubeAuditFlag(args []string) string {
	var value string
	for i, arg := range args {
		if path, ok := strings.CutPrefix(arg, "--audit-log-path="); ok {
			value = path
		} else if arg == "--audit-log-path" && i+1 < len(args) {
			value = args[i+1]
		}
	}
	if !filepath.IsAbs(value) {
		return ""
	}
	return filepath.Clean(value)
}

func kubeStaticAuditPath(pod kubePodSpec, c kubeContainer, name string) string {
	var bestMount, hostPath string
	for _, m := range c.VolumeMounts {
		if !filepath.IsAbs(m.MountPath) {
			continue
		}
		mount := filepath.Clean(m.MountPath)
		if len(mount) <= len(bestMount) || (name != mount && !strings.HasPrefix(name, strings.TrimSuffix(mount, "/")+"/")) {
			continue
		}
		bestMount, hostPath = mount, ""
		sub := filepath.Clean(m.SubPath)
		if m.SubPathExpr != "" || filepath.IsAbs(sub) || sub == ".." || strings.HasPrefix(sub, "../") {
			continue
		}
		for _, v := range pod.Volumes {
			if v.Name == m.Name && v.HostPath != nil && filepath.IsAbs(v.HostPath.Path) {
				hostPath = filepath.Join(v.HostPath.Path, sub, strings.TrimPrefix(name, mount))
				break
			}
		}
	}
	if bestMount == "" {
		return name
	}
	return hostPath
}

func (s runtimeSources) kubeAuditPaths() (paths []string) {
	const source = "kube-apiserver --audit-log-path"
	const limit = 32
	seen := map[string]bool{}
	limited := false
	add := func(name string) {
		if name == "" || seen[name] {
			return
		}
		if len(paths) >= limit {
			limited = true
			return
		}
		seen[name] = true
		paths = append(paths, name)
	}
	s.staticManifests(func(_ string, o kubeObject, pod kubePodSpec) {
		for _, c := range pod.Containers {
			if !strings.HasPrefix(o.Metadata.Name, "kube-apiserver") && c.Name != "kube-apiserver" &&
				(len(c.Command) == 0 || filepath.Base(c.Command[0]) != "kube-apiserver") {
				continue
			}
			args := append(slices.Clone(c.Command), c.Args...)
			if name := kubeAuditFlag(args); name != "" {
				add(kubeStaticAuditPath(pod, c, name))
			}
		}
	})
	s.entries("/proc", 32768, func(entry os.DirEntry) {
		pid := entry.Name()
		if n, err := strconv.Atoi(pid); err != nil || n <= 0 || !entry.IsDir() {
			return
		}
		root := filepath.Join("/proc", pid)
		f, err := s.open(filepath.Join(root, "comm"))
		if err != nil {
			return
		}
		comm, err := io.ReadAll(io.LimitReader(f, 256))
		f.Close()
		if err != nil || strings.TrimSpace(string(comm)) != "kube-apiserver" {
			return
		}
		s.file(filepath.Join(root, "cmdline"), 128<<10, func(data []byte) (int, error) {
			args := strings.Split(strings.TrimRight(string(data), "\x00"), "\x00")
			for _, arg := range args {
				if filepath.Base(arg) == "kube-apiserver" {
					if name := kubeAuditFlag(args); name != "" {
						inProcess := filepath.Join(root, "root", name)
						if processInfo, err := os.Stat(s.path(inProcess)); err == nil &&
							processInfo.Mode().IsRegular() {
							hostInfo, err := os.Stat(s.path(name))
							if err != nil || !os.SameFile(processInfo, hostInfo) {
								name = inProcess
							}
						}
						add(name)
					}
					return 1, nil
				}
			}
			return 0, nil
		})
	})
	if limited {
		s.src.HitLimit(source, len(paths), "审计路径上限")
	} else {
		s.src.Read(source, len(paths), "已发现配置的审计路径")
	}
	return paths
}

func (s runtimeSources) scanKubeAuditLogs(paths []string, results *kubeAuditResults) {
	const limit = 64
	logs := make(map[string]bool)
	scan := func(name string) {
		if logs[name] {
			return
		}
		if len(logs) >= limit {
			s.src.HitLimit("Kubernetes 审计日志", limit, "日志文件上限")
			return
		}
		logs[name] = true
		s.auditFile(name, results)
	}
	for _, name := range paths {
		scan(name)
	}
	dirs := make(map[string][]string)
	var order []string
	for _, name := range paths {
		dir, base := filepath.Dir(name), filepath.Base(name)
		if dirs[dir] == nil {
			order = append(order, dir)
		}
		dirs[dir] = append(dirs[dir], base)
	}
	for _, dir := range order {
		if _, err := os.Stat(s.path(dir)); errors.Is(err, os.ErrNotExist) {
			continue
		}
		var rotated []string
		s.entries(dir, 4096, func(e os.DirEntry) {
			if !e.Type().IsRegular() {
				return
			}
			for _, base := range dirs[dir] {
				if kubeAuditRotation(base, e.Name()) {
					rotated = append(rotated, e.Name())
					break
				}
			}
		})
		slices.Sort(rotated)
		for i := len(rotated) - 1; i >= 0; i-- {
			scan(filepath.Join(dir, rotated[i]))
		}
	}
}

func kubeAuditRotation(base, sibling string) bool {
	if sibling == base+".gz" {
		return true
	}
	plain := strings.TrimSuffix(sibling, ".gz")
	if strings.HasPrefix(plain, base+".") {
		return !strings.HasSuffix(plain, ".xz") && !strings.HasSuffix(plain, ".zst") && !strings.HasSuffix(plain, ".bz2")
	}
	ext := filepath.Ext(base)
	return ext != "" && strings.HasPrefix(plain, strings.TrimSuffix(base, ext)+"-") && strings.HasSuffix(plain, ext)
}
