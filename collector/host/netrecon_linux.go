//go:build linux

package host

import (
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectNetRecon 采集网络现场快照：DNS、ARP、监听端口、路由、防火墙和进程打开文件。
//
// 防火墙以外的现场优先直读 /proc 与 /etc，不调用 ss、netstat、arp、ip 或 lsof。
func CollectNetRecon() []model.NetReconItem {
	const dnsLimit, arpLimit, listenLimit, routeLimit, firewallLimit = 25, 50, 150, 75, 100
	src := shared.SourceFor(model.DimNetRecon, "网络现场快照")
	ddosSrc := shared.SourceFor(model.DimNetRecon, "DDoS 网络协议栈")
	before := readNetworkDrops(ddosSrc, "开始")
	var out []model.NetReconItem
	addSection := func(section string, items []model.NetReconItem, limit int) {
		if len(items) > limit {
			src.HitLimit(section, limit, "网络快照分区条目达到上限")
			items = items[:limit]
		}
		out = append(out, items...)
	}
	var items []model.NetReconItem

	// 1. DNS 配置。命中已知 C2 域名的检测由 CollectHostsTamper 覆盖 hosts 侧，
	// 这里补的是「域名交给谁解析」。
	const dnsPath = "/etc/resolv.conf"
	body, state, detail := shared.ReadLinuxSnapshot(dnsPath, 64*1024)
	dns := parseResolvConf(body)
	src.Record(dnsPath, state, len(dns), detail)
	for _, ns := range dns {
		it := model.NetReconItem{Kind: "DNS", Value: ns, Detail: "/etc/resolv.conf 配置的 DNS 服务器", RiskLevel: model.RiskInfo}
		if silverFoxIPs[ns] {
			it.RiskLevel = model.RiskHigh
			it.RiskReasons = []string{"⚠ DNS 服务器指向已知银狐 C2 IP: " + ns}
		} else if !shared.IsPrivateOrLoopback(ns) {
			it.RiskLevel = model.RiskLow
			it.RiskReasons = []string{"DNS 指向公网地址，若本机应使用内网 DNS 需核实是否被改（T1584.002）"}
		}
		items = append(items, it)
	}
	addSection("DNS", items, dnsLimit)
	items = nil

	// 2. ARP 邻居。
	const arpPath = "/proc/net/arp"
	body, state, detail = shared.ReadLinuxSnapshot(arpPath, 512*1024)
	arp := parseProcNetARP(body)
	src.Record(arpPath, state, len(arp), detail)
	addSection("ARP", arpNetItems(arp), arpLimit)

	// 3. 监听端口，并把套接字 inode 反查到进程。
	var socks []shared.ProcNetListener
	var syn synSnapshot
	for _, s := range []struct{ path, proto string }{
		{"/proc/net/tcp", "tcp"}, {"/proc/net/tcp6", "tcp6"},
		{"/proc/net/udp", "udp"}, {"/proc/net/udp6", "udp6"},
	} {
		body, state, detail := shared.ReadLinuxSnapshot(s.path, 4*1024*1024)
		parsed := shared.ParseProcNetSock(body, s.proto)
		src.Record(s.path, state, len(parsed), detail)
		if strings.HasPrefix(s.proto, "tcp") {
			n := parseSYNTable(body, &syn)
			ddosSrc.Record(s.path, state, n, detail)
		}
		socks = append(socks, parsed...)
	}
	owners, files, fdState := collectProcFDs("/proc", 0)
	fdPath := "/proc/<pid>/fd"
	if fdState.rootErr != nil {
		src.RecordFileErr(fdPath, fdState.rootErr, "")
	} else {
		shared.RecordLinuxSnapshot(src, fdPath, len(files), fdState.limited || fdState.filesLimited, fdState.denied)
	}
	if fdState.names != 0 {
		shared.RecordLinuxSnapshot(src, "/proc/<pid>/comm", fdState.names, fdState.namesLimited, fdState.namesDenied)
	}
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
		it := model.NetReconItem{Kind: "Listen", Value: s.Proto + " " + value, RiskLevel: model.RiskInfo}
		if o, ok := owners[s.Inode]; ok {
			it.Detail = "PID " + strconv.Itoa(o.pid)
			if o.name != "" {
				it.Detail += " (" + o.name + ")"
			}
		} else if resolved > 0 && !fdState.denied && !fdState.limited {
			// 其它套接字都能反查到，唯独这个不行：可能是刚退出的进程留下的 TIME_WAIT 残留，
			// 也可能是进程被藏了。给低分让它排到眼前，判断留给人。
			it.Detail = "持有进程未知（其它套接字均已反查到进程）"
			it.RiskLevel = model.RiskLow
			it.RiskReasons = []string{"监听套接字反查不到持有进程，需确认是否被隐藏"}
		} else {
			it.Detail = "持有进程未知（可能受进程退出、访问权限或扫描上限影响）"
		}
		items = append(items, it)
	}
	addSection("Listen", items, listenLimit)
	items = nil

	for _, s := range []struct {
		path  string
		parse func(string) []routeEntry
	}{{"/proc/net/route", parseProcNetRoute}, {"/proc/net/ipv6_route", parseProcNetIPv6Route}} {
		body, state, detail := shared.ReadLinuxSnapshot(s.path, 4*1024*1024)
		routes := s.parse(body)
		src.Record(s.path, state, len(routes), detail)
		for _, route := range routes {
			items = append(items, routeNetItem(route))
		}
	}
	addSection("Route", items, routeLimit)
	addSection("Firewall", firewallNetItems(collectFirewallSnapshots(shared.RunLinuxSnapshotCommand, src)), firewallLimit)
	addSection("DDoS TCP", syn.findings(), 50)
	addSection("DDoS Raw", collectRawSocketFindings(owners, ddosSrc), 50)
	addSection("DDoS NetStat", networkDropFindings(before, readNetworkDrops(ddosSrc, "结束")), 100)
	out = append(out, files...)
	return out
}

func arpNetItems(arp []arpEntry) []model.NetReconItem {
	var items []model.NetReconItem
	for _, a := range arp {
		detail := a.MAC + " @ " + a.Device
		if a.MAC == "" {
			detail = "未完成解析(仅发出过 ARP 请求，对方未应答) @ " + a.Device
		}
		it := model.NetReconItem{Kind: "ARP", Value: a.IP, Detail: detail, RiskLevel: model.RiskInfo}
		if silverFoxIPs[a.IP] {
			it.RiskLevel = model.RiskHigh
			it.RiskReasons = []string{"⚠ ARP 邻居含已知银狐 C2 IP: " + a.IP}
		}
		items = append(items, it)
	}
	sort.SliceStable(items, func(i, j int) bool {
		return items[i].RiskLevel != model.RiskInfo && items[j].RiskLevel == model.RiskInfo
	})
	return items
}

// socketOwner 持有某个套接字的进程。
type socketOwner struct {
	pid  int
	name string
}

type procFDStatus struct {
	rootErr                       error
	limited, denied, filesLimited bool
	names                         int
	namesLimited, namesDenied     bool
}

func collectProcFDs(proc string, fileLimit int) (owners map[uint64]socketOwner, files []model.NetReconItem, status procFDStatus) {
	owners = make(map[uint64]socketOwner)
	var ordinary []model.NetReconItem
	defer func() {
		if fileLimit > 0 && len(ordinary) > fileLimit-len(files) {
			status.filesLimited = true
			ordinary = ordinary[:fileLimit-len(files)]
		}
		files = append(files, ordinary...)
	}()
	root, err := os.Open(proc)
	if err != nil {
		status.rootErr = err
		return owners, files, status
	}
	defer root.Close()
	const maxProcEntries, maxFDsPerPID, maxFDs = 4096, 4096, 65536
	entries, err := root.ReadDir(maxProcEntries + 1)
	status.denied = err != nil && err != io.EOF
	if len(entries) > maxProcEntries {
		status.limited = true
		entries = entries[:maxProcEntries]
	}
	scannedFDs := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue // 非数字目录（/proc/net 等）
		}
		procDir := filepath.Join(proc, e.Name())
		fdDir := filepath.Join(procDir, "fd")
		dir, err := os.Open(fdDir)
		if err != nil {
			status.denied = status.denied || !os.IsNotExist(err)
			continue
		}
		fds, err := dir.ReadDir(maxFDsPerPID + 1)
		dir.Close()
		status.denied = status.denied || (err != nil && err != io.EOF && !os.IsNotExist(err))
		if len(fds) > maxFDsPerPID {
			status.limited = true
			fds = fds[:maxFDsPerPID]
		}
		var name string
		haveName := false
		processName := func() string {
			if !haveName {
				body, limited, err := shared.ReadLinuxSnapshotFile(filepath.Join(procDir, "comm"), 256)
				status.names++
				status.namesLimited = status.namesLimited || limited
				status.namesDenied = status.namesDenied || err != nil
				name = strings.TrimSpace(body)
				haveName = true
			}
			return name
		}
		for _, fd := range fds {
			if scannedFDs == maxFDs {
				status.limited = true
				return owners, files, status
			}
			scannedFDs++
			path := filepath.Join(fdDir, fd.Name())
			link, err := os.Readlink(path)
			if err != nil {
				status.denied = status.denied || !os.IsNotExist(err)
				continue
			}
			if strings.HasPrefix(link, "socket:[") {
				ino, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]"), 10, 64)
				if err == nil {
					owners[ino] = socketOwner{pid: pid, name: processName()}
				}
			}
			reason, level := openFileRisk(link)
			bucket := &files
			if reason == "" {
				bucket = &ordinary
			}
			if fileLimit > 0 && len(*bucket) >= fileLimit {
				status.filesLimited = true
				continue
			}
			detail := "PID " + e.Name()
			if name := processName(); name != "" {
				detail += " (" + name + ")"
			}
			detail += " fd " + fd.Name()
			item := model.NetReconItem{Kind: "OpenFile", Value: link, Detail: detail, RiskLevel: level}
			if reason != "" {
				item.RiskReasons = []string{reason}
			}
			*bucket = append(*bucket, item)
		}
	}
	return owners, files, status
}

// net6Bracket 给 IPv6 地址加方括号，避免与端口分隔符混淆（"::" + ":80" 读起来是三个冒号）。
func net6Bracket(addr string) string {
	if strings.Contains(addr, ":") {
		return "[" + addr + "]"
	}
	return addr
}
