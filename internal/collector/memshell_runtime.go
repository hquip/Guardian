package collector

import (
	"bytes"
	"fmt"
	"path"
	"strings"
)

type memRuntime uint8

const (
	memRuntimeOther memRuntime = iota
	memRuntimePHP
	memRuntimeNode
	memRuntimePython
)

func memRuntimeFor(name string) memRuntime {
	n := strings.ToLower(name)
	switch {
	case strings.HasPrefix(n, "php"):
		return memRuntimePHP
	case n == "node" || n == "node.exe" || n == "nodejs" || n == "nodejs.exe":
		return memRuntimeNode
	case strings.HasPrefix(n, "python"), strings.HasPrefix(n, "gunicorn"), strings.HasPrefix(n, "uwsgi"):
		return memRuntimePython
	default:
		return memRuntimeOther
	}
}

func runtimeMappedModuleLine(line string) string {
	for i := 0; i < 5; i++ {
		line = strings.TrimLeft(line, " \t")
		n := strings.IndexAny(line, " \t")
		if n < 0 {
			return ""
		}
		if i == 1 && (n < 3 || line[2] != 'x') {
			return ""
		}
		line = line[n:]
	}
	raw := strings.TrimLeft(line, " \t")
	if !strings.HasPrefix(raw, "/") {
		return ""
	}
	file, deleted := strings.CutSuffix(raw, " (deleted)")
	file = path.Clean(file)
	base := path.Base(file)
	native := strings.HasSuffix(base, ".so") || strings.HasSuffix(base, ".node")
	if _, version, ok := strings.Cut(base, ".so."); ok && version != "" &&
		strings.Trim(version, "0123456789.") == "" {
		native = true
	}
	if native {
		if deleted {
			return fmt.Sprintf("运行时映射已删除的原生模块：%q", file)
		}
		for _, dir := range []string{"/tmp/", "/var/tmp/", "/dev/shm/"} {
			if strings.HasPrefix(file, dir) {
				return fmt.Sprintf("运行时映射临时目录中的原生模块：%q", file)
			}
		}
	}
	return ""
}

func runtimeStartupHits(rt memRuntime, args, env []string) []string {
	hits := make(map[string]bool)
	var out []string
	add := func(label string) {
		if !hits[label] {
			hits[label] = true
			out = append(out, label)
		}
	}
	nodeFlag := func(arg string) {
		name, _, _ := strings.Cut(strings.Trim(arg, "\"'"), "=")
		switch name {
		case "-r", "--require":
			add("Node.js 启动时预加载模块（核验来源）")
		case "--inspect", "--inspect-brk":
			add("Node.js 启用了调试接口（检查监听范围）")
		}
	}
	for i := 0; i < len(args); i++ {
		arg := strings.Trim(args[i], "\"'")
		switch rt {
		case memRuntimePHP:
			if !strings.HasPrefix(arg, "-d") {
				continue
			}
			setting := arg[2:]
			if setting == "" && i+1 < len(args) {
				i++
				setting = args[i]
			}
			key, value, ok := strings.Cut(strings.Trim(setting, "\"'"), "=")
			if !ok || strings.Trim(value, " \"'") == "" {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "auto_prepend_file", "auto_append_file", "extension":
				add("PHP 启动时设置 " + strings.ToLower(strings.TrimSpace(key)) + "（核验来源）")
			}
		case memRuntimeNode:
			nodeFlag(arg)
		case memRuntimePython:
			if strings.HasPrefix(arg, "-c") {
				code := arg[2:]
				if code == "" && i+1 < len(args) {
					code = args[i+1]
				}
				if match, _ := matchAny(strings.ToLower(code), []string{"exec(", "eval(", "socket", "pty"}); match != "" {
					add("Python -c 含执行或网络相关调用（核验用途）")
				}
				i = len(args)
			}
		}
	}
	for _, entry := range env {
		key, val, ok := strings.Cut(entry, "=")
		if !ok || val == "" {
			continue
		}
		switch {
		case rt == memRuntimeNode && key == "NODE_OPTIONS":
			for _, flag := range strings.Fields(val) {
				nodeFlag(flag)
			}
		case rt == memRuntimePython && (key == "PYTHONSTARTUP" || key == "PYTHONPATH"):
			add("Python 环境设置 " + key + "（核验来源）")
		}
	}
	return out
}

func runtimeMemoryHits(rt memRuntime, low []byte) []string {
	var hits []string
	switch rt {
	case memRuntimePHP:
		if nearMemoryMarkers(low, "php://input", "eval(", "assert(") {
			hits = append(hits, "PHP 内存中输入流与动态执行特征相邻")
		}
		if nearMemoryMarkers(low, "auto_prepend_file", "php://input", "opcache_invalidate", "opcache_compile_file") {
			hits = append(hits, "PHP 内存含可疑自动前置脚本/OPcache 特征")
		}
	case memRuntimeNode:
		if nearMemoryMarkers(low, "_router.stack", "child_process", "vm.runinthiscontext") {
			hits = append(hits, "Node.js 内存中动态路由与命令/代码执行特征相邻")
		}
	case memRuntimePython:
		if nearMemoryMarkers(low, "add_url_rule", "os.popen", "subprocess") ||
			nearMemoryMarkers(low, "view_functions", "os.popen", "subprocess") {
			hits = append(hits, "Python 内存中动态路由与命令执行特征相邻")
		}
	}
	return hits
}

const memMarkerDistance = 4096

func nearMemoryMarkers(buf []byte, anchor string, markers ...string) bool {
	for base := 0; base < len(buf); {
		i := bytes.Index(buf[base:], []byte(anchor))
		if i < 0 {
			return false
		}
		i += base
		window := buf[max(0, i-memMarkerDistance):min(len(buf), i+len(anchor)+memMarkerDistance)]
		for _, marker := range markers {
			if bytes.Contains(window, []byte(marker)) {
				return true
			}
		}
		base = i + len(anchor)
	}
	return false
}
