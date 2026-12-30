package collector

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v3/process"
)

// cpuSampleInterval 两次 CPU 采样的间隔：先为每个进程记录一次基线，间隔后再读，
// 得到的才是「瞬时占用率」（100% = 一个逻辑核心被占满）。
// gopsutil 单次 CPUPercent() 返回的是进程自创建以来的平均值，会漏掉刚启动的爆发型挖矿。
const cpuSampleInterval = 400 * time.Millisecond

// CollectProcesses 枚举全部进程并做可疑度评分，按风险分降序返回。
func CollectProcesses() []ProcessInfo {
	src := SourceFor(DimProcess, "进程列表")
	procs, err := process.Processes()
	if err != nil {
		if !src.RecordFileErr("进程枚举", err, "") {
			src.NoPermission("进程枚举", err.Error())
		}
		return []ProcessInfo{}
	}

	// 第一次采样：为每个进程建立 CPU 时间基线（Percent(0) 首次调用返回 0 并缓存内部时间）。
	for _, p := range procs {
		_, _ = p.Percent(0)
	}
	time.Sleep(cpuSampleInterval)

	hashCache := make(map[string]string)
	out := make([]ProcessInfo, 0, len(procs))

	for _, p := range procs {
		name, _ := p.Name()
		exe, _ := p.Exe()
		cmd, _ := p.Cmdline()
		user, _ := p.Username()
		ppid, _ := p.Ppid()
		cpu, _ := p.Percent(0) // 相对上一次采样的瞬时 CPU 占用（100% = 一个核心）
		mem, _ := p.MemoryPercent()
		ctime, _ := p.CreateTime()

		info := ProcessInfo{
			PID:        p.Pid,
			PPID:       ppid,
			Name:       name,
			Exe:        exe,
			Cmdline:    cmd,
			Username:   user,
			CPUPercent: cpu,
			MemPercent: mem,
			CreateTime: ctime,
			SHA256:     sha256File(exe, hashCache),
		}
		scoreProcess(&info)
		out = append(out, info)
	}

	annotateMemAnomaly(out)
	annotateProcessTree(out)
	src.Read("进程枚举", len(out), "")

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].CPUPercent > out[j].CPUPercent
	})
	return out
}

const memAnomalyDowngraded = "已降级为关注"

// annotateMemAnomaly 并发扫描各进程内存区（内存马/注入检测），命中即加分标注。
// 用工作池并发，避免逐进程串行 VirtualQueryEx 拖慢整体扫描。
func annotateMemAnomaly(procs []ProcessInfo) {
	const workers = 16

	type memRes struct {
		reasons []string
		score   int
	}
	results := make([]memRes, len(procs))

	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i := range procs {
		if procs[i].PID <= 4 { // 跳过 System Idle / System
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, pid int32) {
			defer wg.Done()
			defer func() { <-sem }()
			reasons, sc := scanMemAnomaly(pid)
			if sc > 0 {
				results[idx] = memRes{reasons, sc}
			}
		}(i, procs[i].PID)
	}
	wg.Wait()

	// 命中面分析：定向内存马/反射注入只命中少数进程；而「遍地开花」(大量进程同现相同特征)
	// 几乎必是装了向全局注入的软件(安全套件 / 输入法 / 游戏加速器 / 录屏overlay 等)，
	// 这类与恶意注入在内存签名上无法区分。命中面过大 → 判为环境性，整体降级避免海量误报，
	// 只保留少量、定向命中的高危信号。
	anomalous := 0
	for _, r := range results {
		if r.score > 0 {
			anomalous++
		}
	}
	systemic := anomalous >= 20 && anomalous*100 >= len(procs)*15 // ≥20 个且占比≥15% 视为环境性广泛注入

	for i := range procs {
		r := results[i]
		if r.score <= 0 {
			continue
		}
		p := &procs[i]
		if systemic {
			// 环境性广泛注入：降为「关注」并注明原因，不逐条升高危。
			p.RiskScore += 10
			p.RiskReasons = append(p.RiskReasons, r.reasons...)
			p.RiskReasons = append(p.RiskReasons,
				fmt.Sprintf("（本机共 %d 个进程存在相同内存特征，疑似安全软件/输入法/加速器等向全局注入而非定向攻击，%s）", anomalous, memAnomalyDowngraded))
		} else {
			p.RiskScore += r.score
			p.RiskReasons = append(p.RiskReasons, r.reasons...)
			if isWebRuntime(p.Name) {
				p.RiskScore += 20
				p.RiskReasons = append(p.RiskReasons,
					"Web/运行时进程("+p.Name+")出现可疑可执行内存，疑似 Web 内存马，建议配合 JVM/运行时工具深查")
			}
		}
		p.RiskLevel = levelFromScore(p.RiskScore)
	}
}

// collectMemShell 只对内存马高发载体进程(java/tomcat/weblogic/jboss/w3wp/php 等)扫描内存中的
// 「内存马家族签名」(哥斯拉/冰蝎/Suo5/蚁剑等)。命中即把对应进程标高危(家族签名低误报，不参与
// annotateMemAnomaly 的系统性降级)，并返回每个被扫描进程的结果(含未命中)供「内存马」标签页展示。
// 局限：抓已知工具/未加密内存马；完全自定义加密的需 JVM-attach 枚举 Filter(见 README Option B)。
func collectMemShell(procs []ProcessInfo) []MemShellItem {
	src := SourceFor(DimMemShell, "中间件内存马扫描")
	const workers = 6
	type helperRes struct {
		label  string
		status SourceState
		detail string
		hits   int
	}
	type scanRes struct {
		hits    []string
		attach  []string
		dyn     int
		diag    memScanDiag
		helpers []helperRes
		scanned bool
	}
	results := make([]scanRes, len(procs))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i := range procs {
		if procs[i].PID <= 4 || !isMemShellTarget(procs[i].Name) || isDevToolPath(procs[i].Exe) {
			continue // 仅扫内存马高发载体；排除 IDE/编辑器/依赖目录的 node/python(常含源码文本，自匹配误报)
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, pid int32, name, exe string) {
			defer wg.Done()
			defer func() { <-sem }()
			h, d, diag := scanMemShell(pid)
			var att []string
			var helpers []helperRes
			if isJVMProc(name) {
				jh, jst, jdet := jvmAttachScan(pid, exe) // 仅 -jvm-attach 开启时真正执行
				att = append(att, jh...)
				if jst != "" {
					helpers = append(helpers, helperRes{label: "JVM attach", status: jst, detail: jdet, hits: len(jh)})
				}
			}
			if isDotNetProc(name) {
				ch, cst, cdet := clrScan(pid) // 仅 -clr-scan 开启时真正执行
				att = append(att, ch...)
				if cst != "" {
					helpers = append(helpers, helperRes{label: "CLR scan", status: cst, detail: cdet, hits: len(ch)})
				}
			}
			results[idx] = scanRes{hits: h, attach: att, dyn: d, diag: diag, helpers: helpers, scanned: true}
		}(i, procs[i].PID, procs[i].Name, procs[i].Exe)
	}
	wg.Wait()

	var items []MemShellItem
	for i := range procs {
		if !results[i].scanned {
			continue
		}
		p := &procs[i]
		diag := results[i].diag
		srcName := fmt.Sprintf("%s(pid=%d) 内存扫描", p.Name, p.PID)
		if diag.status != "" {
			src.Record(srcName, diag.status, len(results[i].hits), diag.detail)
		}
		for _, hr := range results[i].helpers {
			src.Record(fmt.Sprintf("%s(pid=%d) %s", p.Name, p.PID, hr.label), hr.status, hr.hits, hr.detail)
		}

		hits := append(append([]string{}, results[i].hits...), results[i].attach...)
		it := MemShellItem{PID: p.PID, Name: p.Name, Exe: p.Exe, Hits: hits, DynClasses: results[i].dyn}
		if len(hits) > 0 {
			p.RiskScore += 85
			p.RiskReasons = append(p.RiskReasons,
				"⚠ 疑似中间件内存马("+p.Name+")：命中 "+strings.Join(hits, " / ")+"（无文件 Webshell，MITRE T1505.003）")
			p.RiskLevel = levelFromScore(p.RiskScore)
			it.RiskLevel = RiskHigh
			if len(results[i].attach) > 0 {
				it.Note = "JVM-attach/CLR 确认：存在无磁盘来源的动态注入组件(内存马)"
			} else {
				it.Note = "疑似内存马，建议结合 JVM-attach(-jvm-attach)深查并清除"
			}
		} else {
			it.RiskLevel = RiskInfo
			switch diag.status {
			case SourceNoPermission:
				it.Note = "无权限读取进程内存，未完成内存特征扫描（" + diag.detail + "）"
			case SourceMissingDep:
				it.Note = "缺少所需依赖，未完成内存特征扫描（" + diag.detail + "）"
			case SourceNotFound:
				it.Note = "未能打开目标进程，未完成内存特征扫描（" + diag.detail + "）"
			case SourceHitLimit:
				it.Note = "已扫描至内存上限，未发现已知内存马家族特征（" + diag.detail + "）"
			default:
				it.Note = "已扫描，未发现已知内存马家族特征"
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
		`\.gradle\`, `pylance`, `\jdk`, `\.dotnet\`,
	} {
		if strings.Contains(p, m) {
			return true
		}
	}
	return false
}

// isMemShellTarget 内存马高发的中间件载体（比 isWebRuntime 更窄：聚焦 Java/IIS/PHP，
// 排除 node/nginx/dotnet 等以省内存扫描开销并降误报）。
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

// isWebRuntime 判断进程是否为常见 Web 服务 / 托管运行时（内存马高发载体）。
func isWebRuntime(name string) bool {
	n := strings.ToLower(name)
	for _, w := range []string{"java", "javaw", "tomcat", "catalina", "php", "php-fpm",
		"php-cgi", "w3wp", "httpd", "nginx", "node", "dotnet"} {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

// isServiceParent 判断进程名是否为 Web/DB 等服务（其派生 shell 通常意味着 RCE/Webshell）。
func isServiceParent(name string) bool {
	for _, s := range []string{"nginx", "apache", "httpd", "mysqld", "mariadbd",
		"tomcat", "catalina", "java", "php-fpm", "php-cgi", "w3wp", "sqlservr",
		"postgres", "redis-server", "weblogic"} {
		if strings.Contains(name, s) {
			return true
		}
	}
	return false
}

// isShellChild 判断进程名是否为 shell / 解释器（精确匹配，避免 ssh 等误命中）。
func isShellChild(name string) bool {
	n := strings.TrimSuffix(strings.ToLower(name), ".exe")
	switch n {
	case "bash", "sh", "dash", "zsh", "ksh", "ash", "cmd", "powershell", "pwsh",
		"python", "python3", "python2", "perl", "ruby", "nc", "ncat", "netcat":
		return true
	}
	return false
}

// annotateProcessTree 标注异常父子进程关系：Web/DB 服务进程派生 shell/解释器，
// 是 Webshell 命令执行 / RCE 落地的经典信号。
func annotateProcessTree(procs []ProcessInfo) {
	nameByPID := make(map[int32]string, len(procs))
	for i := range procs {
		nameByPID[procs[i].PID] = procs[i].Name
	}
	for i := range procs {
		p := &procs[i]
		parent := strings.ToLower(nameByPID[p.PPID])
		if parent == "" {
			continue
		}
		if isServiceParent(parent) && isShellChild(p.Name) {
			p.RiskScore += 55
			p.RiskReasons = append(p.RiskReasons,
				"异常进程树：由服务进程("+parent+")派生 shell("+p.Name+")，疑似 Webshell/RCE 命令执行")
			p.RiskLevel = levelFromScore(p.RiskScore)
		}
	}
}

func scoreProcess(p *ProcessInfo) {
	var r riskAccumulator
	lname := strings.ToLower(p.Name)
	lexe := strings.ToLower(p.Exe)
	lcmd := strings.ToLower(p.Cmdline)

	if hit, ok := matchAny(lname, minerNames); ok {
		r.add(75, "进程名命中已知挖矿/恶意家族特征: "+hit)
	} else if hit, ok := matchAny(lexe, minerNames); ok {
		r.add(70, "可执行路径命中挖矿/恶意家族特征: "+hit)
	}

	if hit, ok := matchAny(lcmd, suspiciousCmd); ok {
		r.add(45, "命令行含高危特征: "+strings.TrimSpace(hit))
	}

	if p.Exe != "" && inTempDir(p.Exe) {
		r.add(35, "可执行文件位于临时目录，疑似落地载荷")
	}

	if expect, ok := winSystemProcs[lname]; ok {
		if p.Exe != "" && !strings.Contains(lexe, expect) {
			r.add(70, "伪装系统进程（路径不在 "+expect+"）")
		}
	}

	if p.CPUPercent >= 80 {
		r.add(25, "CPU 瞬时占用过高（疑似挖矿 / 异常负载）")
	}

	if p.Exe == "" && p.PID > 4 {
		r.add(10, "无法读取可执行路径（可能权限不足或进程隐藏）")
	}

	p.RiskLevel, p.RiskScore, p.RiskReasons = r.result()
}
