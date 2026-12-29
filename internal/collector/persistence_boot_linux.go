package collector

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const bootFileLimit = 1 << 20

type systemdRoot struct {
	path, user string
	vendor     bool
}

func collectSystemd() []PersistenceItem {
	src := SourceFor(DimPersistence, "systemd")
	homes := homeDirs()
	for _, line := range readLines("/etc/passwd") {
		fields := strings.Split(line, ":")
		if len(fields) == 7 && filepath.IsAbs(fields[5]) && fields[5] != "/" && fields[5] != "/nonexistent" {
			homes = append(homes, fields[5])
		}
	}
	roots := systemdRoots(homes)
	if entries, err := os.ReadDir("/run/user"); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				roots = append(roots, systemdRoot{path: filepath.Join("/run/user", e.Name(), "systemd/user"), user: e.Name()})
			}
		}
		src.Read("/run/user", len(entries), "")
	} else {
		src.RecordFileErr("/run/user", err, "")
	}
	return scanSystemdRoots(roots, src)
}

func systemdRoots(homes []string) []systemdRoot {
	roots := []systemdRoot{
		{path: "/etc/systemd/system"}, {path: "/run/systemd/system"},
		{path: "/usr/local/lib/systemd/system", vendor: true}, {path: "/usr/lib/systemd/system", vendor: true}, {path: "/lib/systemd/system", vendor: true},
		{path: "/etc/systemd/user", user: "user"}, {path: "/run/systemd/user", user: "user"},
		{path: "/usr/local/lib/systemd/user", user: "user", vendor: true},
		{path: "/usr/lib/systemd/user", user: "user", vendor: true}, {path: "/lib/systemd/user", user: "user", vendor: true},
	}
	for _, home := range homes {
		user := filepath.Base(home)
		for _, dir := range []string{".config/systemd/user", ".local/share/systemd/user"} {
			roots = append(roots, systemdRoot{path: filepath.Join(home, dir), user: user})
		}
	}
	return roots
}

func scanSystemdRoots(roots []systemdRoot, src SourceScope) []PersistenceItem {
	var out []PersistenceItem
	seenSources := map[string]bool{}
	walked := map[string]bool{}
	for _, root := range roots {
		root.path = filepath.Clean(root.path)
		if seenSources[root.path] {
			continue
		}
		seenSources[root.path] = true
		path, err := filepath.EvalSymlinks(root.path)
		if err != nil {
			src.RecordFileErr(root.path, err, "")
			continue
		}
		if walked[path] {
			src.Read(root.path, 0, "已通过同一实际目录采集")
			continue
		}
		walked[path] = true
		count, visited := 0, 0
		limited, denied := false, false
		type vendorUnit struct {
			items  []PersistenceItem
			score  int
			recent bool
			target string
			direct bool
		}
		var services []vendorUnit
		_ = filepath.WalkDir(path, func(p string, entry fs.DirEntry, err error) error {
			if err != nil {
				denied = denied || errors.Is(err, os.ErrPermission)
				return nil
			}
			visited++
			if visited > 8192 {
				limited = true
				return fs.SkipAll
			}
			if entry.IsDir() {
				return nil
			}
			name := entry.Name()
			dropIn := strings.HasSuffix(name, ".conf")
			if dropIn {
				name = strings.TrimSuffix(filepath.Base(filepath.Dir(p)), ".d")
				if name == filepath.Base(filepath.Dir(p)) {
					return nil
				}
			}
			typeWide := dropIn && (name == "service" || name == "timer")
			if !typeWide && !strings.HasSuffix(name, ".service") && !strings.HasSuffix(name, ".timer") {
				return nil
			}
			body, hitLimit, err := readLinuxSnapshotFile(p, bootFileLimit)
			limited = limited || hitLimit
			denied = denied || errors.Is(err, os.ErrPermission)
			if err != nil {
				return nil
			}
			count++
			info, _ := os.Stat(p)
			recent := info != nil && withinDays(info.ModTime(), forensicRecentDays)
			target, _ := filepath.EvalSymlinks(p)
			writable := info != nil && info.Mode().Perm()&0022 != 0
			if target != p || path != root.path {
				writable = writable || inTempDir(target) || strings.HasPrefix(target, "/home/") || strings.HasPrefix(target, "/run/user/")
			}
			items := systemdFindings(name, p, root.user, body, root.vendor, dropIn, writable)
			if root.vendor && !dropIn && strings.HasSuffix(name, ".service") {
				if len(items) == 0 {
					items = []PersistenceItem{newPersist("systemd", name, "", p, riskAccumulator{})}
				}
				if target == "" {
					target = p
				}
				unit := vendorUnit{items: items, recent: recent, target: target, direct: target == p}
				for _, item := range items {
					unit.score = max(unit.score, item.RiskScore)
				}
				services = append(services, unit)
			} else {
				out = append(out, items...)
			}
			return nil
		})
		sort.SliceStable(services, func(i, j int) bool {
			if services[i].score != services[j].score {
				return services[i].score > services[j].score
			}
			if services[i].recent != services[j].recent {
				return services[i].recent
			}
			return services[i].direct && !services[j].direct
		})
		const vendorServiceLimit = 100
		seenTargets := make(map[string]bool)
		for _, unit := range services {
			if seenTargets[unit.target] {
				count--
				continue
			}
			seenTargets[unit.target] = true
			if len(seenTargets) <= vendorServiceLimit {
				out = append(out, unit.items...)
			} else {
				limited = true
			}
		}
		recordLinuxSnapshot(src, root.path, count, limited, denied)
	}
	return out
}

func bootFinding(category, name, value, path, user string) PersistenceItem {
	item := newPersistItem(category, name, value, path, user)
	for _, prefix := range []string{"/home/", "/run/user/"} {
		if strings.Contains(value, prefix) {
			item = bump(item, 25, "引用用户可写路径 "+prefix)
			break
		}
	}
	if strings.Contains(value, "LD_PRELOAD=") {
		item = bump(item, 45, "配置 LD_PRELOAD")
	}
	return item
}

func systemdFindings(name, path, user, body string, vendor, dropIn, writable bool) []PersistenceItem {
	service, timer := parseSystemdSettings(body)
	category := "systemd"
	if dropIn {
		category = "systemd drop-in"
	}
	var out []PersistenceItem
	makeItem := func(category, value string) PersistenceItem {
		item := bootFinding(category, name, value, path, user)
		if writable && (vendor || user == "") {
			item = bump(item, 25, "单元文件位于用户可写路径或可被组/其他用户写入")
		}
		return item
	}
	for _, setting := range service {
		item := makeItem(category, setting.key+"="+setting.value)
		if setting.key == "Environment" {
			item.Command = "Environment=[值已隐藏]"
		}
		out = append(out, item)
	}
	if (name == "timer" || strings.HasSuffix(name, ".timer")) && (!dropIn || len(timer) > 0) {
		if !dropIn {
			category = "systemd timer"
		}
		item := makeItem(category, systemdTimerSummary(name, timer, dropIn))
		out = append(out, item)
	}
	return out
}

func collectSysV() []PersistenceItem {
	dirs := []string{"/etc/init.d", "/etc/rc.d/init.d"}
	rc, _ := filepath.Glob("/etc/rc*.d")
	rh, _ := filepath.Glob("/etc/rc.d/rc*.d")
	return scanSysV(append(append(dirs, rc...), rh...), SourceFor(DimPersistence, "SysV"))
}

func scanSysV(dirs []string, src SourceScope) []PersistenceItem {
	var out []PersistenceItem
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			src.RecordFileErr(dir, err, "")
			continue
		}
		count := 0
		limited, denied := false, false
		for _, e := range entries {
			if e.IsDir() || strings.EqualFold(e.Name(), "README") || strings.HasPrefix(e.Name(), ".") ||
				(filepath.Base(dir) != "init.d" && !strings.HasPrefix(e.Name(), "S")) {
				continue
			}
			path := filepath.Join(dir, e.Name())
			body, state, _ := readLinuxSnapshot(path, bootFileLimit)
			limited = limited || state == SourceHitLimit
			denied = denied || state == SourceNoPermission
			if state != SourceRead && state != SourceHitLimit {
				continue
			}
			count++
			info, _ := os.Stat(path)
			target, _ := filepath.EvalSymlinks(path)
			item := newPersist("SysV", e.Name(), target, path, sysVScriptRisk(body))
			if inTempDir(target) || (info != nil && info.Mode().Perm()&0022 != 0) {
				item = bump(item, 40, "SysV 脚本目标位于临时目录或允许组/其他用户写入")
			}
			standardDir := filepath.Dir(target) == "/etc/init.d" || filepath.Dir(target) == "/etc/rc.d/init.d"
			if !standardDir || (!strings.Contains(body, "### BEGIN INIT INFO") && !strings.Contains(body, "# chkconfig:")) {
				item = bump(item, 20, "非标准 SysV 启动脚本或链接目标")
			}
			if item.RiskScore > 0 || (info != nil && withinDays(info.ModTime(), forensicRecentDays)) {
				out = append(out, item)
			}
		}
		recordLinuxSnapshot(src, dir, count, limited, denied)
	}
	return out
}
