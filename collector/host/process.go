package host

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v3/process"

	"guardian/collector/memshell"
	"guardian/collector/shared"
	"guardian/model"
)

// cpuSampleInterval 两次 CPU 采样的间隔：先为每个进程记录一次基线，间隔后再读，
// 得到的才是「瞬时占用率」（100% = 一个逻辑核心被占满）。
// gopsutil 单次 CPUPercent() 返回的是进程自创建以来的平均值，会漏掉刚启动的爆发型挖矿。
const cpuSampleInterval = 400 * time.Millisecond

// CollectProcesses 枚举全部进程并做可疑度评分，按风险分降序返回。
func CollectProcesses() []model.ProcessInfo {
	src := shared.SourceFor(model.DimProcess, "进程列表")
	procs, err := process.Processes()
	if err != nil {
		if !src.RecordFileErr("进程枚举", err, "") {
			src.NoPermission("进程枚举", err.Error())
		}
		return []model.ProcessInfo{}
	}

	// 第一次采样：为每个进程建立 CPU 时间基线（Percent(0) 首次调用返回 0 并缓存内部时间）。
	for _, p := range procs {
		_, _ = p.Percent(0)
	}
	time.Sleep(cpuSampleInterval)

	hashCache := make(map[string]string)
	out := make([]model.ProcessInfo, 0, len(procs))
	cwdDenied := 0

	for _, p := range procs {
		name, _ := p.Name()
		exe, _ := p.Exe()
		cmd, _ := p.Cmdline()
		user, _ := p.Username()
		ppid, _ := p.Ppid()
		cpu, _ := p.Percent(0) // 相对上一次采样的瞬时 CPU 占用（100% = 一个核心）
		mem, _ := p.MemoryPercent()
		ctime, _ := p.CreateTime()
		var cwd string
		if runtime.GOOS == "linux" {
			var err error
			cwd, err = p.Cwd()
			if os.IsPermission(err) {
				cwdDenied++
			}
		}

		info := model.ProcessInfo{
			PID:        p.Pid,
			PPID:       ppid,
			Name:       name,
			Exe:        exe,
			Cmdline:    cmd,
			Cwd:        cwd,
			Username:   user,
			CPUPercent: cpu,
			MemPercent: mem,
			CreateTime: ctime,
			SHA256:     shared.SHA256File(exe, hashCache),
		}
		scoreProcess(&info)
		out = append(out, info)
	}

	annotateMemAnomaly(out)
	annotateProcessTree(out)
	src.Read("进程枚举", len(out), "")
	if cwdDenied > 0 {
		src.NoPermission("/proc/*/cwd", fmt.Sprintf("%d 个进程的工作目录无法读取", cwdDenied))
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].CPUPercent > out[j].CPUPercent
	})
	return out
}

// annotateMemAnomaly 并发扫描各进程内存区（内存马/注入检测），命中即加分标注。
// 用工作池并发，避免逐进程串行 VirtualQueryEx 拖慢整体扫描。
func annotateMemAnomaly(procs []model.ProcessInfo) {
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
			reasons, sc := memshell.ScanMemoryAnomalies(pid)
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
		if r.score >= shared.RiskHighMin {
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
		if r.score < shared.RiskHighMin {
			p.RiskScore = max(p.RiskScore, r.score)
			p.RiskReasons = append(p.RiskReasons, r.reasons...)
		} else if systemic {
			// 环境性广泛注入：降为「关注」并注明原因，不逐条升高危。
			p.RiskScore += 10
			p.RiskReasons = append(p.RiskReasons, r.reasons...)
			p.RiskReasons = append(p.RiskReasons,
				fmt.Sprintf("（本机共 %d 个进程存在相同内存特征，疑似安全软件/输入法/加速器等向全局注入而非定向攻击，%s）", anomalous, memshell.MemAnomalyDowngraded))
		} else {
			p.RiskScore += r.score
			p.RiskReasons = append(p.RiskReasons, r.reasons...)
			if isWebRuntime(p.Name) {
				p.RiskScore += 20
				p.RiskReasons = append(p.RiskReasons,
					"Web/运行时进程("+p.Name+")出现可疑可执行内存，疑似 Web 内存马，建议配合 JVM/运行时工具深查")
			}
		}
		p.RiskLevel = shared.LevelFromScore(p.RiskScore)
	}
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
func annotateProcessTree(procs []model.ProcessInfo) {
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
			p.RiskLevel = shared.LevelFromScore(p.RiskScore)
		}
	}
}

func scoreProcess(p *model.ProcessInfo) {
	var r shared.RiskAccumulator
	lname := strings.ToLower(p.Name)
	lexe := strings.ToLower(p.Exe)
	lcmd := strings.ToLower(p.Cmdline)

	if hit, ok := shared.MatchAny(lname, shared.MinerNames); ok {
		r.Add(75, "进程名命中已知挖矿/恶意家族特征: "+hit)
	} else if hit, ok := shared.MatchAny(lexe, shared.MinerNames); ok {
		r.Add(70, "可执行路径命中挖矿/恶意家族特征: "+hit)
	}

	if hit, ok := shared.MatchAny(lcmd, shared.SuspiciousCmd); ok {
		r.Add(45, "命令行含高危特征: "+strings.TrimSpace(hit))
	}

	if hit := processNameMatch(*p, dnsTunnelTools); hit != "" {
		r.Add(65, "进程名命中 DNS 隧道工具: "+hit)
	}

	if p.Exe != "" && shared.InTempDir(p.Exe) {
		r.Add(35, "可执行文件位于临时目录，疑似落地载荷")
	}

	if expect, ok := shared.WinSystemProcs[lname]; ok {
		if p.Exe != "" && !strings.Contains(lexe, expect) {
			r.Add(70, "伪装系统进程（路径不在 "+expect+"）")
		}
	}

	if p.CPUPercent >= 80 {
		r.Add(25, "CPU 瞬时占用过高（疑似挖矿 / 异常负载）")
	}

	if p.Exe == "" && p.PID > 4 {
		r.Add(10, "无法读取可执行路径（可能权限不足或进程隐藏）")
	}

	p.RiskLevel, p.RiskScore, p.RiskReasons = r.Result()
}
