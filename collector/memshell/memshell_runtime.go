package memshell

import (
	"bytes"
	"fmt"
	"path"
	"strings"
	"sync/atomic"

	"guardian/collector/shared"
	"guardian/model"
)

type memRuntime uint8

const (
	memRuntimeOther memRuntime = iota
	memRuntimePHP
	memRuntimeNode
	memRuntimePython
)

var runtimeAttachOn atomic.Bool

func SetRuntimeAttach(on bool) { runtimeAttachOn.Store(on) }

type runtimeEvidence struct {
	hits   []string
	state  model.SourceState
	detail string
}

func (e runtimeEvidence) record(src model.SourceScope, source string) string {
	src.Record(source, e.state, len(e.hits), e.detail)
	if e.state == model.SourceRead {
		return ""
	}
	return fmt.Sprintf("%s 未完整检查（%s）：%s", source, e.state, e.detail)
}

func runtimeAttachScan(src model.SourceScope, pid int32, rt memRuntime, args, env []string) ([]string, string) {
	if rt == memRuntimeOther {
		return nil, ""
	}
	if !runtimeAttachOn.Load() {
		return nil, "未执行运行时深度枚举（-runtime-attach 未开启）"
	}
	var e runtimeEvidence
	if rt == memRuntimePHP {
		e = runtimeEvidence{state: model.SourceUnsupported, detail: "PHP 没有安全的远程运行时枚举接口；仅检查进程内存与文件描述符"}
	} else {
		e = inspectRuntime(pid, rt, args, env)
	}
	return e.hits, e.record(src, fmt.Sprintf("PID %d 运行时深度枚举", pid))
}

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
				if match, _ := shared.MatchAny(strings.ToLower(code), []string{"exec(", "eval(", "socket", "pty"}); match != "" {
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
		if nearMemoryMarkers(low, "php://input", phpExecMarkers...) {
			hits = append(hits, phpInputExecSignal)
		}
		for _, hook := range phpHooks {
			if nearMemoryMarkers(low, hook, phpExecMarkers...) {
				hits = append(hits, phpHookExecSignal)
				break
			}
		}
		if nearMemoryMarkerGroups(low, "ignore_user_abort(", 1024, []string{"unlink("}, []string{"file_put_contents("}) {
			hits = append(hits, phpSelfModifySignal)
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

const (
	phpInputExecSignal  = "PHP 内存中输入流与动态执行特征相邻"
	phpHookExecSignal   = "PHP 内存中回调与动态执行特征相邻"
	phpSelfModifySignal = "PHP 内存中发现疑似自删除并重写的脚本"
)

var phpExecMarkers = []string{"eval(", "assert(", "system(", "shell_exec(", "passthru(", "exec(", "proc_open("}
var phpHooks = []string{"register_shutdown_function(", "set_error_handler(", "ob_start("}

func phpMemoryBackdoorHit(low []byte) bool {
	for _, input := range []string{"'php://input'", `"php://input"`} {
		if nearMemoryMarkerGroups(low, input, 512, []string{"file_get_contents(", "fopen("}, []string{"eval("}) {
			return true
		}
		if nearMemoryMarkerGroups(low, input, 512, phpHooks, phpExecMarkers) {
			return true
		}
	}
	return false
}

func phpScriptFD(target string) (hit string, deleted bool) {
	file, deleted := strings.CutSuffix(target, " (deleted)")
	if !strings.HasPrefix(file, "/") || !strings.EqualFold(path.Ext(file), ".php") {
		return "", false
	}
	if deleted {
		return fmt.Sprintf("PHP 持有已删除的脚本：%q", file), true
	}
	for _, dir := range []string{"/tmp/", "/var/tmp/", "/dev/shm/"} {
		if strings.HasPrefix(path.Clean(file), dir) {
			return fmt.Sprintf("PHP 持有临时目录中的脚本：%q", file), false
		}
	}
	return "", false
}

const memMarkerDistance = 4096

func nearMemoryMarkers(buf []byte, anchor string, markers ...string) bool {
	return nearMemoryMarkerGroups(buf, anchor, memMarkerDistance, markers)
}

func nearMemoryMarkerGroups(buf []byte, anchor string, distance int, groups ...[]string) bool {
	for base := 0; base < len(buf); {
		i := bytes.Index(buf[base:], []byte(anchor))
		if i < 0 {
			return false
		}
		i += base
		start, end := max(0, i-distance), min(len(buf), i+len(anchor)+distance)
		matched := true
		for _, group := range groups {
			found := false
			for _, marker := range group {
				if containsMemoryMarker(buf, start, end, marker) {
					found = true
					break
				}
			}
			if !found {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
		base = i + len(anchor)
	}
	return false
}

func containsMemoryMarker(buf []byte, start, end int, marker string) bool {
	needle := []byte(marker)
	if marker != "exec(" {
		return bytes.Contains(buf[start:end], needle)
	}
	for start < end {
		off := bytes.Index(buf[start:end], needle)
		if off < 0 {
			return false
		}
		pos := start + off
		if phpBareExec(buf[:pos]) {
			return true
		}
		start = pos + len(needle)
	}
	return false
}

func phpBareExec(prefix []byte) bool {
	if len(prefix) == 0 {
		return true
	}
	b := prefix[len(prefix)-1]
	if b >= 0x80 || b == '_' || b == '$' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' {
		return false
	}
	prefix = bytes.TrimRight(prefix, " \t\r\n")
	return !bytes.HasSuffix(prefix, []byte("->")) && !bytes.HasSuffix(prefix, []byte("::"))
}
