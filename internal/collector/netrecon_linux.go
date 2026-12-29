//go:build linux

package collector

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// CollectNetRecon 采集网络现场快照：DNS 配置 / ARP 邻居 / 监听端口。
//
// 全部直读 /proc 与 /etc，不调用 ss、netstat、arp、ip 等用户态工具。这不只是为了少依赖：
// 这几个命令是 LD_PRELOAD / 替换二进制型 rootkit 的首要挂钩目标，用它们排查后门端口，
// 相当于让嫌疑人自己写口供。内核导出的 /proc 文本要伪造得改内核模块，门槛高一个量级。
func CollectNetRecon() []NetReconItem {
	var out []NetReconItem
	add := func(it NetReconItem) bool {
		out = append(out, it)
		return len(out) < netReconMaxItems
	}

	// 1. DNS 配置。命中已知 C2 域名的检测由 CollectHostsTamper 覆盖 hosts 侧，
	// 这里补的是「域名交给谁解析」。
	for _, ns := range parseResolvConf(readFileLimit("/etc/resolv.conf", 64*1024)) {
		it := NetReconItem{Kind: "DNS", Value: ns, Detail: "/etc/resolv.conf 配置的 DNS 服务器", RiskLevel: RiskInfo}
		if silverFoxIPs[ns] {
			it.RiskLevel = RiskHigh
			it.RiskReasons = []string{"⚠ DNS 服务器指向已知银狐 C2 IP: " + ns}
		} else if !isPrivateOrLoopback(ns) {
			it.RiskLevel = RiskLow
			it.RiskReasons = []string{"DNS 指向公网地址，若本机应使用内网 DNS 需核实是否被改（T1584.002）"}
		}
		if !add(it) {
			return out
		}
	}

	// 2. ARP 邻居。
	for _, a := range parseProcNetARP(readFileLimit("/proc/net/arp", 512*1024)) {
		detail := a.MAC + " @ " + a.Device
		if a.MAC == "" {
			detail = "未完成解析(仅发出过 ARP 请求，对方未应答) @ " + a.Device
		}
		it := NetReconItem{Kind: "ARP", Value: a.IP, Detail: detail, RiskLevel: RiskInfo}
		if silverFoxIPs[a.IP] {
			it.RiskLevel = RiskHigh
			it.RiskReasons = []string{"⚠ ARP 邻居含已知银狐 C2 IP: " + a.IP}
		}
		if !add(it) {
			return out
		}
	}

	// 3. 监听端口，并把套接字 inode 反查到进程。
	var socks []listenEntry
	for _, s := range []struct{ path, proto string }{
		{"/proc/net/tcp", "tcp"}, {"/proc/net/tcp6", "tcp6"},
		{"/proc/net/udp", "udp"}, {"/proc/net/udp6", "udp6"},
	} {
		socks = append(socks, parseProcNetSock(readFileLimit(s.path, 4*1024*1024), s.proto)...)
	}
	owners := socketOwners()
	// resolved 用来区分「反查不到是因为权限不足」还是「这个套接字真的没有对应进程」。
	// 不加这个判断的话，非 root 运行时每一行都会反查失败，满屏「进程未知」告警——
	// 而误报会训练使用者忽略这个维度，比不做检测更糟。
	resolved := 0
	for _, s := range socks {
		if _, ok := owners[s.Inode]; ok {
			resolved++
		}
	}
	for _, s := range socks {
		value := net6Bracket(s.Addr) + ":" + strconv.FormatUint(uint64(s.Port), 10)
		it := NetReconItem{Kind: "Listen", Value: s.Proto + " " + value, RiskLevel: RiskInfo}
		if o, ok := owners[s.Inode]; ok {
			it.Detail = "PID " + strconv.Itoa(o.pid)
			if o.name != "" {
				it.Detail += " (" + o.name + ")"
			}
		} else if resolved > 0 {
			// 其它套接字都能反查到，唯独这个不行：可能是刚退出的进程留下的 TIME_WAIT 残留，
			// 也可能是进程被藏了。给低分让它排到眼前，判断留给人。
			it.Detail = "持有进程未知（其它套接字均已反查到进程）"
			it.RiskLevel = RiskLow
			it.RiskReasons = []string{"监听套接字反查不到持有进程，需确认是否被隐藏"}
		} else {
			it.Detail = "持有进程未知（当前权限不足以读取其它进程的 fd，建议以 root 重跑）"
		}
		if !add(it) {
			return out
		}
	}
	return out
}

// socketOwner 持有某个套接字的进程。
type socketOwner struct {
	pid  int
	name string
}

// socketOwners 建立 套接字 inode → 进程 的映射。
//
// 做法是遍历 /proc/[pid]/fd/ 下的符号链接，值形如 "socket:[12345]"。这是 ss/lsof 的同一条路径，
// 只是不经过它们的二进制。非 root 时读不到其它用户的 fd 目录，此时映射会是不完整的——
// 调用方必须能区分「查不到」与「不存在」，否则会把权限问题报成隐藏进程。
func socketOwners() map[uint64]socketOwner {
	out := make(map[uint64]socketOwner)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return out
	}
	const maxScanPIDs = 4096 // 防御性上限：容器逃逸等场景下 /proc 可能异常庞大
	scanned := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue // 非数字目录（/proc/net 等）
		}
		if scanned++; scanned > maxScanPIDs {
			break
		}
		fdDir := "/proc/" + e.Name() + "/fd"
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue // 权限不足或进程已退出
		}
		name := ""
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			ino, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]"), 10, 64)
			if err != nil {
				continue
			}
			if name == "" {
				name = strings.TrimSpace(readFileLimit("/proc/"+e.Name()+"/comm", 256))
			}
			out[ino] = socketOwner{pid: pid, name: name}
		}
	}
	return out
}

// net6Bracket 给 IPv6 地址加方括号，避免与端口分隔符混淆（"::" + ":80" 读起来是三个冒号）。
func net6Bracket(addr string) string {
	if strings.Contains(addr, ":") {
		return "[" + addr + "]"
	}
	return addr
}
