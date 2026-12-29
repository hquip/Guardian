//go:build linux

package collector

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// CollectHiddenProcs 检测用户态 rootkit 隐藏进程：
// 对比 /proc 目录列举（readdir）出的 PID 与逐个 stat /proc/<pid> 能命中的 PID，
// 若某 PID 能 stat 到却不在 readdir 列表里 = 疑似被 rootkit 从目录枚举中隐藏。
//
// 降噪关键：线程(TID)的 /proc/<tid> 也能 stat 到，但本就不出现在 /proc readdir（readdir 只列线程组主进程），
// 因此必须用 Tgid==Pid 过滤掉线程，否则会把 multipathd/gmain/gdbus 等大量线程误判为隐藏进程；
// 同时做二次 readdir 复核，排除首次快照之后才新建/退出的竞态进程。
func CollectHiddenProcs() []PersistenceItem {
	readProc := func() map[int]bool {
		m := map[int]bool{}
		if entries, err := os.ReadDir("/proc"); err == nil {
			for _, e := range entries {
				if pid, err := strconv.Atoi(e.Name()); err == nil {
					m[pid] = true
				}
			}
		}
		return m
	}
	visible := readProc()
	if len(visible) == 0 {
		return nil
	}

	maxPID := 32768
	if b, err := os.ReadFile("/proc/sys/kernel/pid_max"); err == nil {
		if v, err := strconv.Atoi(trimRight(string(b))); err == nil && v > 0 && v <= 4194304 {
			maxPID = v
		}
	}

	var candidates []int
	for pid := 1; pid <= maxPID; pid++ {
		if visible[pid] {
			continue
		}
		if _, err := os.Stat("/proc/" + strconv.Itoa(pid) + "/stat"); err != nil {
			continue
		}
		if !isThreadGroupLeader(pid) {
			continue // 线程(TID)而非主进程，正常现象，跳过
		}
		candidates = append(candidates, pid)
	}
	if len(candidates) == 0 {
		return nil
	}

	fresh := readProc() // 二次快照排除竞态
	var out []PersistenceItem
	for _, pid := range candidates {
		if fresh[pid] || !isThreadGroupLeader(pid) {
			continue
		}
		name := ""
		if c, e := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm"); e == nil {
			name = trimRight(string(c))
		}
		item := newPersistItem("隐藏进程", "PID "+strconv.Itoa(pid)+" "+name,
			"/proc/"+strconv.Itoa(pid), "/proc", "")
		item = bump(item, 85, "进程对 /proc 目录枚举隐藏（用户态 rootkit 强指征）")
		out = append(out, item)
	}
	return out
}

// isThreadGroupLeader 判断 /proc/<pid> 是否为线程组主进程（Tgid==Pid）；线程(TID)返回 false。
// 读不到 status 时保守返回 false（避免把瞬时/不可读进程误判为隐藏）。
func isThreadGroupLeader(pid int) bool {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Tgid:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				if v, e := strconv.Atoi(f[1]); e == nil {
					return v == pid
				}
			}
			return false
		}
	}
	return false
}

func trimRight(s string) string {
	for len(s) > 0 {
		c := s[len(s)-1]
		if c == '\n' || c == '\r' || c == ' ' || c == 0 || c == '\t' {
			s = s[:len(s)-1]
		} else {
			break
		}
	}
	return s
}

// knownRootkitModules 已知 LKM 内核级 Rootkit 模块名特征（小写）。
var knownRootkitModules = []string{
	"diamorphine", "reptile", "sutekh", "kbeast", "adore", "knark", "modhide",
	"suterusu", "azazel", "jynx", "beurk", "rooty", "enyelkm", "vlany", "rkit",
}

// CollectRootkitExtra 汇总 Linux 上的 Rootkit 增强检测：可疑内核模块、隐藏监听端口、
// 进程 LD_PRELOAD 注入，作为持久化/后门项上报。
func CollectRootkitExtra() []PersistenceItem {
	var out []PersistenceItem
	out = append(out, collectKernelModules()...)
	out = append(out, collectHiddenPorts()...)
	out = append(out, collectLdPreloadEnv()...)
	return out
}

// collectKernelModules 检测加载了已知内核级 Rootkit 特征的模块（/proc/modules + /sys/module）。
func collectKernelModules() []PersistenceItem {
	var out []PersistenceItem
	seen := map[string]bool{}
	check := func(name, src string) {
		if hit, ok := matchAny(strings.ToLower(name), knownRootkitModules); ok && !seen[name] {
			seen[name] = true
			item := newPersistItem("内核模块", name, src, src, "")
			item = bump(item, 90, "加载了已知内核级 Rootkit 模块特征: "+hit)
			out = append(out, item)
		}
	}
	for _, line := range readTextLines("/proc/modules") {
		if f := strings.Fields(line); len(f) > 0 {
			check(f[0], "/proc/modules")
		}
	}
	if entries, err := os.ReadDir("/sys/module"); err == nil {
		for _, e := range entries {
			check(e.Name(), "/sys/module/"+e.Name())
		}
	}
	return out
}

// collectHiddenPorts 比对 /proc/net/tcp 的 LISTEN 端口与 ss/netstat 输出，找出被隐藏的端口。
func collectHiddenPorts() []PersistenceItem {
	procPorts := procNetListenPorts()
	if len(procPorts) == 0 {
		return nil
	}
	toolPorts, ok := ssListenPorts()
	if !ok {
		return nil // ss/netstat 不可用，无法可靠比对，避免误报
	}
	var out []PersistenceItem
	for p := range procPorts {
		if !toolPorts[p] {
			item := newPersistItem("隐藏端口", "TCP/"+itoa(p), "/proc/net 监听但 ss/netstat 不可见", "/proc/net", "")
			item = bump(item, 70, "端口在 /proc/net 处于 LISTEN 却不出现在 ss/netstat，疑似被 Rootkit 隐藏")
			out = append(out, item)
		}
	}
	return out
}

// procNetListenPorts 解析 /proc/net/tcp{,6}，返回所有处于 LISTEN(0A) 的本地端口。
func procNetListenPorts() map[int]bool {
	ports := map[int]bool{}
	for _, fp := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		for i, line := range readTextLines(fp) {
			if i == 0 {
				continue // 表头
			}
			f := strings.Fields(line)
			if len(f) < 4 || f[3] != "0A" { // 0A = TCP_LISTEN
				continue
			}
			if c := strings.IndexByte(f[1], ':'); c >= 0 {
				if v, err := strconv.ParseInt(f[1][c+1:], 16, 32); err == nil {
					ports[int(v)] = true
				}
			}
		}
	}
	return ports
}

// ssListenPorts 执行 ss / netstat 取其可见的 TCP LISTEN 端口集合；都不可用时返回 ok=false。
func ssListenPorts() (map[int]bool, bool) {
	var raw string
	if _, err := exec.LookPath("ss"); err == nil {
		if r, ok := runVerifyCmd(15*time.Second, "ss", "-H", "-ltn"); ok {
			raw = r
		}
	}
	if raw == "" {
		if _, err := exec.LookPath("netstat"); err == nil {
			if r, ok := runVerifyCmd(15*time.Second, "netstat", "-ltn"); ok {
				raw = r
			}
		}
	}
	if raw == "" {
		return nil, false
	}
	ports := map[int]bool{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		local := f[3] // ss/-ltn 与 netstat -ltn 的本地地址都在第 4 列
		if c := strings.LastIndexByte(local, ':'); c >= 0 {
			if v, err := strconv.Atoi(local[c+1:]); err == nil && v > 0 && v <= 65535 {
				ports[v] = true
			}
		}
	}
	return ports, true
}

// collectLdPreloadEnv 遍历进程环境变量，发现设置了 LD_PRELOAD 注入共享库的进程（用户态 Hook 后门）。
func collectLdPreloadEnv() []PersistenceItem {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []PersistenceItem
	seen := map[string]bool{}
	cnt := 0
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		cnt++
		if cnt > 5000 {
			break
		}
		data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/environ")
		if err != nil {
			continue
		}
		for _, kv := range strings.Split(string(data), "\x00") {
			if !strings.HasPrefix(kv, "LD_PRELOAD=") || len(kv) <= len("LD_PRELOAD=") {
				continue
			}
			val := kv[len("LD_PRELOAD="):]
			if seen[val] {
				continue
			}
			seen[val] = true
			name := ""
			if c, e2 := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm"); e2 == nil {
				name = trimRight(string(c))
			}
			item := newPersistItem("LD_PRELOAD", name+" (PID "+strconv.Itoa(pid)+")", val,
				"/proc/"+strconv.Itoa(pid)+"/environ", "")
			item = bump(item, 55, "进程设置 LD_PRELOAD 注入共享库，疑似用户态 Hook/后门: "+val)
			out = append(out, item)
		}
	}
	return out
}
