package memshell

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/shirou/gopsutil/v3/process"

	"guardian/collector/shared"
	"guardian/model"
)

func processArgsOrSnapshot(args []string, snapshot string) []string {
	if slices.ContainsFunc(args, func(arg string) bool { return strings.TrimSpace(arg) != "" }) {
		return args
	}
	return strings.Fields(snapshot)
}

// collectMemShell 只对内存马高发载体进程(java/tomcat/weblogic/jboss/w3wp/php 等)扫描内存中的
// 内存马家族签名与运行时异常，并返回每个目标进程的覆盖情况和命中。
func CollectMemShell(procs []model.ProcessInfo) []model.MemShellItem {
	const workers = 6
	src := shared.SourceFor(model.DimMemShell, "内存马扫描")
	jvmSource := shared.SourceFor(model.DimMemShell, "JVM Attach")
	clrSource := shared.SourceFor(model.DimMemShell, "CLR Scan")
	moduleSource := shared.SourceFor(model.DimMemShell, "运行时原生模块")
	runtimeSource := shared.SourceFor(model.DimMemShell, "运行时代码与钩子")
	phpSource := shared.SourceFor(model.DimMemShell, "PHP 脚本描述符")
	type scanRes struct {
		families    []string
		signals     []string
		attach      []string
		php         []string
		jvmNote     string
		clrNote     string
		runtimeNote string
		phpNote     string
		dyn         int
		coverage    memScanDiag
	}
	results := make([]scanRes, len(procs))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i := range procs {
		p := &procs[i]
		rt := memRuntimeFor(p.Name)
		if rt == memRuntimeOther {
			exe := strings.TrimSuffix(p.Exe, " (deleted)")
			rt = memRuntimeFor(path.Base(strings.ReplaceAll(exe, "\\", "/")))
		}
		if p.PID <= 4 || (rt == memRuntimeOther && !isMemShellTarget(p.Name)) || isDevToolPath(p.Exe) {
			continue // 仅扫内存马高发载体；排除 IDE/编辑器/依赖目录的 node/python(常含源码文本，自匹配误报)
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, pid int32, name, cmdline string, rt memRuntime) {
			defer wg.Done()
			defer func() { <-sem }()
			jvm := IsJVMProc(name)
			var args []string
			if jvm || rt != memRuntimeOther {
				target := &process.Process{Pid: pid}
				args, _ = target.CmdlineSlice()
				args = processArgsOrSnapshot(args, cmdline)
			}
			h, signals, phpBackdoor, d, coverage := scanMemShell(pid, rt)
			phpMemorySignal := rt == memRuntimePHP && slices.ContainsFunc(signals, func(hit string) bool {
				return hit == phpInputExecSignal || hit == phpHookExecSignal || hit == phpSelfModifySignal
			})
			var env []string
			if rt == memRuntimeNode || rt == memRuntimePython {
				env = memRuntimeEnv(pid)
			}
			signals = append(signals, runtimeStartupHits(rt, args, env)...)
			if rt != memRuntimeOther {
				signals = append(signals, memRuntimeModuleHits(moduleSource, pid)...)
			}
			att, runtimeNote := runtimeAttachScan(runtimeSource, pid, rt, args, env)
			var php []string
			var phpNote string
			if rt == memRuntimePHP {
				fd, deleted := inspectPHPScriptFD(pid)
				phpNote = fd.record(phpSource, fmt.Sprintf("/proc/%d/fd", pid))
				if phpBackdoor {
					php = append(php, "PHP 私有内存中发现请求输入与动态代码执行的组合")
				} else if deleted && phpMemorySignal {
					php = append(php, "PHP 已删除脚本描述符与可疑内存特征同时出现")
				}
				signals = append(signals, fd.hits...)
			}
			var jvmNote string
			var clrNote string
			if jvm {
				signals = append(signals, jvmStartupHits(args)...)
				att, jvmNote = jvmAttachScan(jvmSource, pid)
			}
			if isDotNetProc(name) {
				clrHits, state, detail := clrScan(pid) // 仅 -clr-scan 开启时真正执行
				att = append(att, clrHits...)
				if state != "" {
					clrSource.Record(fmt.Sprintf("%s(pid=%d) CLR scan", name, pid), state, len(clrHits), detail)
					if state != model.SourceRead {
						clrNote = "CLR 未完成检查（" + string(state) + "）：" + detail
					}
				}
			}
			results[idx] = scanRes{families: h, signals: signals, attach: att, php: php, jvmNote: jvmNote, clrNote: clrNote, runtimeNote: runtimeNote, phpNote: phpNote, dyn: d, coverage: coverage}
		}(i, p.PID, p.Name, p.Cmdline, rt)
	}
	wg.Wait()

	var items []model.MemShellItem
	for i := range procs {
		result := results[i]
		if result.coverage.status == "" {
			continue
		}
		p := &procs[i]
		hits := append(append(result.families, result.attach...), result.signals...)
		hits = append(hits, result.php...)
		src.Record(fmt.Sprintf("%s(pid=%d) 内存扫描", p.Name, p.PID), result.coverage.status, len(result.families), result.coverage.detail)
		it := model.MemShellItem{PID: p.PID, Name: p.Name, Exe: p.Exe, Hits: hits, DynClasses: result.dyn}
		switch {
		case len(result.families) > 0 || len(result.attach) > 0 || len(result.php) > 0:
			p.RiskScore += 85
			p.RiskReasons = append(p.RiskReasons,
				"⚠ 疑似中间件内存马("+p.Name+")：命中 "+strings.Join(hits, " / ")+"（无文件 Webshell，MITRE T1505.003）")
			p.RiskLevel = shared.LevelFromScore(p.RiskScore)
			it.RiskLevel = model.RiskHigh
			if len(result.attach) > 0 {
				it.Note = "运行时深度检查发现可疑组件或字节码，需结合应用基线核验"
			} else if len(result.php) > 0 {
				it.Note = "PHP 进程内存发现高风险线索，需结合脚本来源核验"
			} else {
				it.Note = "命中已知内存马家族特征，建议结合运行时取证核验"
			}
		case len(result.signals) > 0:
			p.RiskScore += 30
			p.RiskReasons = append(p.RiskReasons, "运行时异常线索，需核验: "+strings.Join(result.signals, " / "))
			p.RiskLevel = shared.LevelFromScore(p.RiskScore)
			it.RiskLevel = model.RiskMedium
			it.Note = "运行时启发式线索，不代表已确认内存马"
		default:
			it.RiskLevel = model.RiskInfo
			if result.coverage.status == model.SourceRead {
				it.Note = "已扫描，未发现已知内存马家族特征"
			}
		}
		if result.coverage.status != model.SourceRead {
			if it.Note != "" {
				it.Note += "；"
			}
			it.Note += "进程内存未完整扫描（" + string(result.coverage.status) + "）：" + result.coverage.detail
		}
		for _, note := range []string{result.jvmNote, result.clrNote, result.phpNote, result.runtimeNote} {
			if note != "" {
				if it.Note != "" {
					it.Note += "；"
				}
				it.Note += note
			}
		}
		items = append(items, it)
	}
	if len(items) == 0 {
		src.NotFound("中间件进程", "未发现运行中的 Java/PHP/.NET/Node 等中间件进程")
	}
	return items
}

// isDevToolPath 判断进程 exe 是否位于 IDE/编辑器/包管理/Electron 助手等开发工具目录。
// 这类 node/python 进程内存里常驻源码、文档、威胁情报文本，会把安全关键词(godzilla/suo5 等)
// 当成"内存里出现的字符串"自匹配 → 误报。真实服务端的 node/python 应用不在这些目录下。
func isDevToolPath(exe string) bool {
	p := strings.ToLower(exe)
	for _, m := range []string{
		`\cursor\`, `\microsoft vs code`, `\vscode\`, `\.vscode`, `\vscode-server`,
		`\antigravity\`, `\jetbrains\`, `intellij`, `pycharm`, `goland`, `webstorm`, `\rider`,
		`android studio`, `\sublime`, `\atom\`, `\node_modules\`, `\resources\app\`,
		`\appdata\local\programs\`, `\nvm\`, `\scoop\`, `\chocolatey\`, `\.cargo\`, `\go\pkg\`,
		// 语言服务器 / 开发工具链(会索引源码，含安全特征字符串 → 自匹配误报)
		`gopls`, `\go\bin\`, `rust-analyzer`, `\.rustup\`, `clangd`, `language-server`,
		`\.gradle\`, `pylance`, `\.dotnet\`,
	} {
		if strings.Contains(p, m) {
			return true
		}
	}
	return false
}

// isMemShellTarget 内存马高发的应用运行时（不扫描反向代理等进程）。
func isMemShellTarget(name string) bool {
	n := strings.ToLower(name)
	for _, w := range []string{
		// Java
		"java", "javaw", "jsvc", "tomcat", "catalina", "weblogic", "jboss", "wildfly",
		// .NET / IIS
		"w3wp", "iisexpress", "dotnet",
		// PHP
		"php", "php-cgi", "php-fpm",
		// Python / Node / Ruby Web 运行时
		"node", "python", "gunicorn", "uwsgi", "puma", "ruby",
	} {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}
