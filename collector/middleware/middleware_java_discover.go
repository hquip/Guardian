package middleware

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/shirou/gopsutil/v3/process"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	javaWildFly           = "WildFly/JBoss"
	javaWebLogic          = "Oracle WebLogic"
	javaWebSphere         = "IBM WebSphere"
	javaMiddlewareEntries = 512
)

type javaMiddlewareRoot struct {
	kind, dir, managementBind string
}

func recordJavaMiddlewareError(scope model.SourceScope, path string, err error, detail string) {
	if !scope.RecordFileErr(path, err, detail) {
		scope.HitLimit(path, 0, detail)
	}
}

func javaMiddlewareDir(scope model.SourceScope, dir string, visit func(os.DirEntry)) bool {
	info, err := os.Stat(dir)
	if err != nil {
		recordJavaMiddlewareError(scope, dir, err, "无法枚举中间件目录")
		return false
	}
	if !info.IsDir() {
		scope.HitLimit(dir, 0, "中间件目录路径不是目录")
		return false
	}
	f, err := os.Open(dir)
	if err != nil {
		recordJavaMiddlewareError(scope, dir, err, "无法枚举中间件目录")
		return false
	}
	defer f.Close()
	entries, err := f.ReadDir(javaMiddlewareEntries + 1)
	clipped := len(entries) > javaMiddlewareEntries
	if clipped {
		scope.HitLimit(dir, javaMiddlewareEntries, "中间件目录条目达到上限")
		entries = entries[:javaMiddlewareEntries]
	}
	if err != nil && !errors.Is(err, io.EOF) {
		recordJavaMiddlewareError(scope, dir, err, "无法完整枚举中间件目录")
	}
	for _, entry := range entries {
		if shared.ScanAborted() {
			return false
		}
		visit(entry)
	}
	return !clipped && (err == nil || errors.Is(err, io.EOF))
}

func javaMiddlewareSubdirs(scope model.SourceScope, dir string, visit func(string)) {
	javaMiddlewareDir(scope, dir, func(entry os.DirEntry) {
		p := filepath.Join(dir, entry.Name())
		if entry.IsDir() {
			visit(p)
		} else if entry.Type()&os.ModeSymlink != 0 {
			if fi, err := os.Stat(p); err != nil {
				recordJavaMiddlewareError(scope, p, err, "无法检查中间件子目录")
			} else if fi.IsDir() {
				visit(p)
			}
		}
	})
}

func javaMiddlewareProcessRoots(args []string, cwd string) []javaMiddlewareRoot {
	props := map[string]string{}
	var wl, was bool
	for _, arg := range args {
		switch arg {
		case "weblogic.Server":
			wl = true
		case "com.ibm.ws.runtime.WsServer":
			was = true
		}
		if key, value, ok := strings.Cut(strings.TrimPrefix(arg, "-D"), "="); ok && strings.HasPrefix(arg, "-D") {
			props[key] = value
		}
	}
	local := func(dir string) bool {
		return !strings.HasPrefix(strings.ReplaceAll(dir, "\\", "/"), "//")
	}
	if !local(cwd) {
		cwd = ""
	}
	resolve := func(dir string) string {
		if !local(dir) {
			return ""
		}
		if dir != "" && filepath.IsAbs(cwd) && !filepath.IsAbs(dir) {
			return filepath.Join(cwd, dir)
		}
		return dir
	}
	var out []javaMiddlewareRoot
	jbossBase := props["jboss.server.base.dir"]
	if home := resolve(props["jboss.home.dir"]); filepath.IsAbs(home) && jbossBase == "" {
		jbossBase = filepath.Join(home, "standalone")
	}
	if p := resolve(jbossBase); filepath.IsAbs(p) {
		out = append(out, javaMiddlewareRoot{javaWildFly, p, props["jboss.bind.address.management"]})
	}
	if home := resolve(props["weblogic.home"]); filepath.IsAbs(home) {
		out = append(out, javaMiddlewareRoot{javaWebLogic, filepath.Clean(home), ""})
		wl = true
	}
	if wl {
		base := resolve(props["weblogic.RootDirectory"])
		if base == "" {
			base = cwd
		}
		if filepath.IsAbs(base) {
			out = append(out, javaMiddlewareRoot{javaWebLogic, base, ""})
		}
	}
	if was {
		if profile := resolve(props["user.install.root"]); filepath.IsAbs(profile) {
			out = append(out, javaMiddlewareRoot{javaWebSphere, profile, ""})
		}
		if home := resolve(props["was.install.root"]); filepath.IsAbs(home) {
			out = append(out, javaMiddlewareRoot{javaWebSphere, home, ""})
		}
		if filepath.IsAbs(cwd) && filepath.Base(cwd) == "bin" {
			out = append(out, javaMiddlewareRoot{javaWebSphere, filepath.Dir(cwd), ""})
		}
	}
	return out
}

func discoverJavaMiddleware(scope model.SourceScope) []javaMiddlewareRoot {
	var candidates []javaMiddlewareRoot
	add := func(kind, dir string) {
		if filepath.IsAbs(dir) {
			candidates = append(candidates, javaMiddlewareRoot{kind, filepath.Clean(dir), ""})
		}
	}
	for _, key := range []string{"JBOSS_HOME", "WILDFLY_HOME"} {
		if home := os.Getenv(key); filepath.IsAbs(home) {
			add(javaWildFly, filepath.Join(home, "standalone"))
		}
	}
	for _, key := range []string{"DOMAIN_HOME", "WL_HOME", "MW_HOME"} {
		add(javaWebLogic, os.Getenv(key))
	}
	add(javaWebSphere, os.Getenv("WAS_HOME"))
	if runtime.GOOS != "windows" {
		for _, dir := range []string{"/opt", "/usr/local", "/opt/IBM", "/usr/IBM"} {
			javaMiddlewareDir(scope, dir, func(entry os.DirEntry) {
				if !entry.IsDir() && entry.Type()&os.ModeSymlink == 0 {
					return
				}
				name := strings.ToLower(entry.Name())
				path := filepath.Join(dir, entry.Name())
				switch {
				case (dir == "/opt" || dir == "/usr/local") && (strings.HasPrefix(name, "wildfly") || strings.HasPrefix(name, "jboss")):
					add(javaWildFly, filepath.Join(path, "standalone"))
				case (dir == "/opt/IBM" || dir == "/usr/IBM") && strings.HasPrefix(name, "websphere"):
					add(javaWebSphere, path)
				}
			})
		}
		for _, dir := range []string{"/u01/oracle", "/opt/oracle", "/opt/weblogic"} {
			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				add(javaWebLogic, dir)
			}
		}
	}
	procs, err := process.Processes()
	if err != nil {
		scope.Unavailable("Java 进程", "无法枚举中间件 Java 进程")
	}
	for _, proc := range procs {
		if shared.ScanAborted() {
			break
		}
		name, err := proc.Name()
		if err != nil {
			continue
		}
		switch strings.ToLower(name) {
		case "java", "java.exe", "javaw", "javaw.exe":
		default:
			continue
		}
		args, err := proc.CmdlineSlice()
		if err != nil {
			recordJavaMiddlewareError(scope, "Java PID "+shared.Itoa(int(proc.Pid)), err, "无法读取 Java 进程参数")
			continue
		}
		cwd, _ := proc.Cwd()
		candidates = append(candidates, javaMiddlewareProcessRoots(args, cwd)...)
	}
	return resolveJavaMiddlewareRoots(candidates, scope)
}

func resolveJavaMiddlewareRoots(candidates []javaMiddlewareRoot, scope model.SourceScope) []javaMiddlewareRoot {
	var roots []javaMiddlewareRoot
	visited := map[[2]string]bool{}
	seen := map[[2]string]int{}
	add := func(root javaMiddlewareRoot) {
		key := [2]string{root.kind, webLogPathKey(root.dir)}
		if idx, ok := seen[key]; ok {
			if root.managementBind != "" {
				roots[idx].managementBind = root.managementBind
			}
			return
		}
		seen[key] = len(roots)
		roots = append(roots, root)
	}
	var find func(javaMiddlewareRoot, int)
	find = func(root javaMiddlewareRoot, depth int) {
		if shared.ScanAborted() {
			return
		}
		if root.kind == javaWildFly {
			if len(roots) >= middlewareMaxConfigs {
				scope.HitLimit(root.kind, len(roots), "中间件安装目录搜索达到上限")
				return
			}
			add(root)
			return
		}
		key := [2]string{root.kind, webLogPathKey(root.dir)}
		if visited[key] {
			return
		}
		if len(visited) >= middlewareMaxConfigs {
			scope.HitLimit(root.kind, len(visited), "中间件安装目录搜索达到上限")
			return
		}
		visited[key] = true
		marker := filepath.Join(root.dir, "config", "config.xml")
		if root.kind == javaWebSphere {
			marker = filepath.Join(root.dir, "config", "cells")
		}
		if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
			add(root)
			return
		}
		if depth == 0 {
			add(root)
			scope.NotFound(marker, "未发现中间件域或概要文件配置")
			return
		}
		rels := []string{"user_projects/domains", "domains"}
		if root.kind == javaWebSphere {
			rels = []string{"profiles"}
		}
		for _, rel := range rels {
			javaMiddlewareSubdirs(scope, filepath.Join(root.dir, filepath.FromSlash(rel)), func(dir string) {
				find(javaMiddlewareRoot{root.kind, dir, ""}, 0)
			})
		}
		javaMiddlewareSubdirs(scope, root.dir, func(dir string) {
			name := strings.ToLower(filepath.Base(dir))
			switch root.kind {
			case javaWebLogic:
				if name == "oracle_common" || name == "server" || name == "user_projects" || name == "domains" {
					return
				}
			case javaWebSphere:
				if !strings.HasPrefix(name, "appserver") && !strings.HasPrefix(name, "websphere") {
					return
				}
			}
			if depth > 1 {
				find(javaMiddlewareRoot{root.kind, dir, ""}, depth-1)
			} else {
				marker := "config/config.xml"
				if root.kind == javaWebSphere {
					marker = "config/cells"
				}
				if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(marker))); !errors.Is(err, os.ErrNotExist) {
					find(javaMiddlewareRoot{root.kind, dir, ""}, 0)
				}
			}
		})
		if root.kind == javaWebLogic && strings.HasPrefix(strings.ToLower(filepath.Base(root.dir)), "wlserver") {
			parent := filepath.Dir(root.dir)
			for _, rel := range []string{"user_projects/domains", "domains"} {
				javaMiddlewareSubdirs(scope, filepath.Join(parent, filepath.FromSlash(rel)), func(dir string) {
					find(javaMiddlewareRoot{root.kind, dir, ""}, 0)
				})
			}
		}
	}
	for _, root := range candidates {
		if root.kind == javaWebLogic && root.dir == filepath.Clean(os.Getenv("DOMAIN_HOME")) {
			find(root, 0)
		} else {
			find(root, 2)
		}
	}
	return roots
}
