package persistence

import (
	"errors"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

const bootFileLimit = 1 << 20

type systemdRoot struct {
	path, user string
	vendor     bool
}

func collectSystemd() []model.PersistenceItem {
	src := shared.SourceFor(model.DimPersistence, "systemd")
	homes := shared.LinuxHomeDirs()
	homeUsers := make(map[string]string)
	for _, line := range shared.ReadLinuxLines("/etc/passwd") {
		fields := strings.Split(line, ":")
		if len(fields) == 7 && filepath.IsAbs(fields[5]) && fields[5] != "/" && fields[5] != "/nonexistent" {
			homes = append(homes, fields[5])
			homeUsers[filepath.Clean(fields[5])] = fields[0]
		}
	}
	roots := systemdRoots(homes)
	for i := range roots {
		root := &roots[i]
		if root.user != "" && (strings.HasSuffix(root.path, "/.config/systemd/user") || strings.HasSuffix(root.path, "/.local/share/systemd/user")) {
			home := filepath.Dir(filepath.Dir(filepath.Dir(root.path)))
			if username := homeUsers[home]; username != "" {
				root.user = username
			}
		}
	}
	if entries, err := os.ReadDir("/run/user"); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				username := e.Name()
				if account, err := user.LookupId(username); err == nil {
					username = account.Username
				}
				roots = append(roots, systemdRoot{path: filepath.Join("/run/user", e.Name(), "systemd/user"), user: username})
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

func scanSystemdRoots(roots []systemdRoot, src model.SourceScope) []model.PersistenceItem {
	var out []model.PersistenceItem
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
			items  []model.PersistenceItem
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
			body, hitLimit, err := shared.ReadLinuxSnapshotFile(p, bootFileLimit)
			limited = limited || hitLimit
			denied = denied || errors.Is(err, os.ErrPermission)
			if err != nil {
				return nil
			}
			count++
			info, _ := os.Stat(p)
			recent := info != nil && shared.WithinDays(info.ModTime(), shared.ForensicRecentDays)
			target, _ := filepath.EvalSymlinks(p)
			writable := info != nil && info.Mode().Perm()&0022 != 0
			if target != p || path != root.path {
				writable = writable || shared.InTempDir(target) || strings.HasPrefix(target, "/home/") || strings.HasPrefix(target, "/run/user/")
			}
			items := systemdFindings(name, p, root.user, body, root.vendor, dropIn, writable)
			if root.vendor && !dropIn && strings.HasSuffix(name, ".service") {
				if len(items) == 0 {
					items = []model.PersistenceItem{shared.ScoredPersistence("systemd", name, "", p, shared.RiskAccumulator{})}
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
		seenTargets := make(map[string]bool)
		for _, unit := range services {
			if seenTargets[unit.target] {
				count--
				continue
			}
			seenTargets[unit.target] = true
			out = append(out, unit.items...)
		}
		shared.RecordLinuxSnapshot(src, root.path, count, limited, denied)
	}
	return out
}

func bootFinding(category, name, value, path, user string) model.PersistenceItem {
	item := shared.NewPersistItem(category, name, value, path, user)
	for _, prefix := range []string{"/home/", "/run/user/"} {
		if strings.Contains(value, prefix) {
			item = shared.BumpPersistence(item, 25, "引用用户可写路径 "+prefix)
			break
		}
	}
	if strings.Contains(value, "LD_PRELOAD=") {
		item = shared.BumpPersistence(item, 45, "配置 LD_PRELOAD")
	}
	return item
}

func systemdFindings(name, path, user, body string, vendor, dropIn, writable bool) []model.PersistenceItem {
	service, timer := parseSystemdSettings(body)
	category := "systemd"
	if dropIn {
		category = "systemd drop-in"
	}
	var out []model.PersistenceItem
	makeItem := func(category, value string) model.PersistenceItem {
		item := bootFinding(category, name, value, path, user)
		if writable && (vendor || user == "") {
			item = shared.BumpPersistence(item, 25, "单元文件位于用户可写路径或可被组/其他用户写入")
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

func collectSysV() []model.PersistenceItem {
	dirs := []string{"/etc/init.d", "/etc/rc.d/init.d"}
	rc, _ := filepath.Glob("/etc/rc*.d")
	rh, _ := filepath.Glob("/etc/rc.d/rc*.d")
	return scanSysV(append(append(dirs, rc...), rh...), shared.SourceFor(model.DimPersistence, "SysV"))
}

func scanSysV(dirs []string, src model.SourceScope) []model.PersistenceItem {
	var out []model.PersistenceItem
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
			body, state, _ := shared.ReadLinuxSnapshot(path, bootFileLimit)
			limited = limited || state == model.SourceHitLimit
			denied = denied || state == model.SourceNoPermission
			if state != model.SourceRead && state != model.SourceHitLimit {
				continue
			}
			count++
			info, _ := os.Stat(path)
			target, _ := filepath.EvalSymlinks(path)
			item := shared.ScoredPersistence("SysV", e.Name(), target, path, sysVScriptRisk(body))
			if shared.InTempDir(target) || (info != nil && info.Mode().Perm()&0022 != 0) {
				item = shared.BumpPersistence(item, 40, "SysV 脚本目标位于临时目录或允许组/其他用户写入")
			}
			standardDir := filepath.Dir(target) == "/etc/init.d" || filepath.Dir(target) == "/etc/rc.d/init.d"
			if !standardDir || (!strings.Contains(body, "### BEGIN INIT INFO") && !strings.Contains(body, "# chkconfig:")) {
				item = shared.BumpPersistence(item, 20, "非标准 SysV 启动脚本或链接目标")
			}
			if item.RiskScore > 0 || (info != nil && shared.WithinDays(info.ModTime(), shared.ForensicRecentDays)) {
				out = append(out, item)
			}
		}
		shared.RecordLinuxSnapshot(src, dir, count, limited, denied)
	}
	return out
}
