package collector

import (
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

type routeEntry struct {
	destination netip.Prefix
	source      netip.Prefix
	gateway     netip.Addr
	device      string
	metric      uint64
	flags       uint64
}

func parseProcNetRoute(body string) []routeEntry {
	var out []routeEntry
	for _, line := range strings.Split(body, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 {
			continue
		}
		dst, dstOK := routeIPv4(f[1])
		gateway, gwOK := routeIPv4(f[2])
		mask, maskOK := routeIPv4(f[7])
		flags, flagsErr := strconv.ParseUint(f[3], 16, 32)
		metric, metricErr := strconv.ParseUint(f[6], 10, 32)
		if !dstOK || !gwOK || !maskOK || flagsErr != nil || metricErr != nil {
			continue
		}
		prefix, bits := net.IPMask(mask.AsSlice()).Size()
		if bits != 32 {
			continue
		}
		out = append(out, routeEntry{destination: netip.PrefixFrom(dst, prefix).Masked(), gateway: gateway, device: f[0], metric: metric, flags: flags})
	}
	return out
}

func routeIPv4(s string) (netip.Addr, bool) {
	n, err := strconv.ParseUint(s, 16, 32)
	if err != nil || len(s) != 8 {
		return netip.Addr{}, false
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], uint32(n))
	return netip.AddrFrom4(b), true
}

func parseProcNetIPv6Route(body string) []routeEntry {
	var out []routeEntry
	for _, line := range strings.Split(body, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		dst, dstOK := routeIPv6(f[0])
		gateway, gwOK := routeIPv6(f[4])
		prefix, prefixErr := strconv.ParseUint(f[1], 16, 8)
		srcPrefix, srcPrefixErr := strconv.ParseUint(f[3], 16, 8)
		metric, metricErr := strconv.ParseUint(f[5], 16, 32)
		flags, flagsErr := strconv.ParseUint(f[8], 16, 32)
		if !dstOK || !gwOK || prefixErr != nil || prefix > 128 || srcPrefixErr != nil || srcPrefix > 128 || metricErr != nil || flagsErr != nil {
			continue
		}
		route := routeEntry{destination: netip.PrefixFrom(dst, int(prefix)).Masked(), gateway: gateway, device: f[9], metric: metric, flags: flags}
		if srcPrefix > 0 {
			src, ok := routeIPv6(f[2])
			if !ok {
				continue
			}
			route.source = netip.PrefixFrom(src, int(srcPrefix)).Masked()
		}
		out = append(out, route)
	}
	return out
}

func routeIPv6(s string) (netip.Addr, bool) {
	var b [16]byte
	if len(s) != hex.EncodedLen(len(b)) {
		return netip.Addr{}, false
	}
	_, err := hex.Decode(b[:], []byte(s))
	return netip.AddrFrom16(b), err == nil
}

func routeNetItem(route routeEntry) NetReconItem {
	gateway := "on-link"
	if !route.gateway.IsUnspecified() {
		gateway = route.gateway.String()
	}
	detail := "via " + gateway + " dev " + route.device + " metric " + strconv.FormatUint(route.metric, 10) + " flags 0x" + strconv.FormatUint(route.flags, 16)
	if route.source.IsValid() {
		detail = "from " + route.source.String() + " " + detail
	} else if route.destination.Bits() == 0 && route.flags&0x201 == 1 {
		detail += "（默认路由）"
	}
	it := NetReconItem{Kind: "Route", Value: route.destination.String(), Detail: detail, RiskLevel: RiskInfo}
	var hits []string
	for ip := range silverFoxIPs {
		addr, err := netip.ParseAddr(ip)
		if err == nil && (addr == route.gateway || (route.destination.Bits() > 0 && route.destination.Contains(addr))) {
			hits = append(hits, ip)
		}
	}
	if len(hits) > 0 {
		sort.Strings(hits)
		it.RiskLevel = RiskHigh
		it.RiskReasons = []string{silverFoxTag + "：路由目的网段或网关匹配已知 C2 IP: " + strings.Join(hits, ", ")}
	}
	return it
}

func skipOpenFile(target string) bool {
	target = strings.TrimSuffix(target, " (deleted)")
	if target == "/dev/null" {
		return true
	}
	for _, prefix := range []string{"anon_inode:", "pipe:", "socket:", "/dev/pts/", "/dev/tty"} {
		if strings.HasPrefix(target, prefix) {
			return true
		}
	}
	return false
}

func openFileRisk(target string) (reason string, level RiskLevel) {
	if strings.HasPrefix(target, "/memfd:") || strings.HasPrefix(target, "memfd:") {
		return "memfd 匿名内存文件", RiskLow
	}
	if !strings.HasPrefix(target, "/") {
		return "", RiskInfo
	}
	if strings.HasSuffix(target, " (deleted)") {
		return "文件已删除但进程仍持有", RiskLow
	}
	for _, prefix := range []string{"/tmp/", "/var/tmp/", "/dev/shm/"} {
		if strings.HasPrefix(target, prefix) {
			return "临时目录中的打开文件", RiskLow
		}
	}
	switch target {
	case "/etc/shadow", "/etc/passwd", "/etc/sudoers":
		return "打开了敏感系统文件，核实进程用途", RiskInfo
	}
	if strings.HasPrefix(target, "/etc/ssh/") || strings.HasPrefix(target, "/etc/sudoers.d/") || strings.Contains(target, "/.ssh/") {
		return "打开了敏感配置或 SSH 文件，核实进程用途", RiskInfo
	}
	return "", RiskInfo
}

// 本文件只放 /proc/net/* 的纯解析逻辑，不带平台标签、不碰文件系统。
// 拆出来的理由和 buildinfo.parseVCS 一样：解析结果的正确性靠样本数据验证最扎实，
// 而 /proc 的内容在开发机上无法构造（Windows 上根本没有），把解析留在读文件的函数里
// 等于这段代码永远只能靠上真机碰运气。分开之后两个平台都能跑这些测试。

// listenEntry 一条监听中的套接字（来自 /proc/net/{tcp,tcp6,udp,udp6}）。
type listenEntry struct {
	Proto string // tcp / tcp6 / udp / udp6
	Addr  string // 本地地址，IPv6 不带方括号
	Port  uint32
	Inode uint64 // 套接字 inode，用于反查持有它的进程
	UID   int    // 套接字属主 UID，-1 表示未解析出
}

// arpEntry 一条 ARP 邻居记录（来自 /proc/net/arp）。
type arpEntry struct {
	IP     string
	MAC    string
	Device string
}

// tcpStateListen 是 /proc/net/tcp 的 st 字段里 TCP_LISTEN 的值（内核 include/net/tcp_states.h）。
// 以十六进制字符串出现，即 "0A"。
const tcpStateListen = 0x0A

// netReconMaxItems 单次采集的条目上限。ARP 表在大二层网络里可以有上千条，
// 全量塞进报告只会淹没真正要看的东西。
const netReconMaxItems = 500

// parseProcNetARP 解析 /proc/net/arp。
//
// ARP 表是横向移动排查的核心证据：它记录了本机近期实际通信过的同网段主机，
// 即使攻击者清掉了连接记录，二层邻居缓存仍会留下痕迹。
func parseProcNetARP(content string) []arpEntry {
	var out []arpEntry
	for i, line := range strings.Split(content, "\n") {
		if i == 0 {
			continue // 表头 "IP address HW type Flags HW address Mask Device"
		}
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		// Flags 位 0x2 (ATF_COM) 表示条目已完成解析。未完成的条目 MAC 是全零，
		// 代表「尝试联系过但没应答」——这本身有价值（扫描痕迹），所以不丢弃，只标注。
		mac := f[3]
		if strings.HasPrefix(f[2], "0x") {
			if flags, err := strconv.ParseUint(f[2][2:], 16, 32); err == nil && flags&0x2 == 0 {
				mac = "" // 未完成条目：MAC 字段是占位的 00:00:00:00:00:00，报出来会误导
			}
		}
		if net.ParseIP(f[0]) == nil {
			continue
		}
		out = append(out, arpEntry{IP: f[0], MAC: mac, Device: f[5]})
	}
	return out
}

// parseProcNetSock 解析 /proc/net/{tcp,tcp6,udp,udp6}，只返回处于监听状态的套接字。
//
// 与 gopsutil 的连接表互补而非重复：gopsutil 走的也是 /proc，但会做名称解析和过滤，
// 两者对不上时说明有东西在中间做了手脚。更重要的是用户态工具（ss/netstat）容易被
// LD_PRELOAD 型 rootkit 挂钩过滤掉指定端口，而这里直读内核导出的原始文本。
//
// proto 决定 UDP 的判定方式：UDP 没有 LISTEN 状态，一个绑定了端口但对端为空的
// UDP 套接字就等价于在监听。
func parseProcNetSock(content, proto string) []listenEntry {
	isUDP := strings.HasPrefix(proto, "udp")
	var out []listenEntry
	for i, line := range strings.Split(content, "\n") {
		if i == 0 {
			continue // 表头
		}
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		st, err := strconv.ParseUint(f[3], 16, 32)
		if err != nil {
			continue
		}
		remAddr, remPort, okRem := parseHexAddr(f[2])
		if isUDP {
			// 已连接的 UDP（对端非空）属于会话，不算监听面。
			if !okRem || remPort != 0 {
				continue
			}
			_ = remAddr
		} else if st != tcpStateListen {
			continue
		}
		addr, port, ok := parseHexAddr(f[1])
		if !ok {
			continue
		}
		e := listenEntry{Proto: proto, Addr: addr, Port: port, UID: -1}
		if uid, err := strconv.Atoi(f[7]); err == nil {
			e.UID = uid
		}
		if ino, err := strconv.ParseUint(f[9], 10, 64); err == nil {
			e.Inode = ino
		}
		out = append(out, e)
	}
	return out
}

// parseHexAddr 解析 /proc/net/* 的 "地址:端口" 字段，如 "0100007F:1F90" → 127.0.0.1, 8080。
//
// 地址是内核按主机字节序（x86/ARM 均为小端）导出的十六进制，所以每 4 字节一组内部需要反转；
// IPv6 是 4 个这样的 32 位字拼接。直接按字符顺序读会得到镜像颠倒的地址——
// 127.0.0.1 会变成 1.0.0.127，看上去像个合法 IP，不会报错，只是全错。
func parseHexAddr(s string) (string, uint32, bool) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return "", 0, false
	}
	hexIP, hexPort := s[:i], s[i+1:]
	port64, err := strconv.ParseUint(hexPort, 16, 32)
	if err != nil {
		return "", 0, false
	}
	if len(hexIP) != 8 && len(hexIP) != 32 {
		return "", 0, false
	}
	raw := make([]byte, 0, len(hexIP)/2)
	for j := 0; j < len(hexIP); j += 8 {
		word := make([]byte, 0, 4)
		for k := 0; k < 8; k += 2 {
			b, err := strconv.ParseUint(hexIP[j+k:j+k+2], 16, 8)
			if err != nil {
				return "", 0, false
			}
			word = append(word, byte(b))
		}
		// 组内字节反转，把小端的 32 位字还原为网络序。
		for k := len(word) - 1; k >= 0; k-- {
			raw = append(raw, word[k])
		}
	}
	ip := net.IP(raw)
	if ip == nil {
		return "", 0, false
	}
	return ip.String(), uint32(port64), true
}

// parseResolvConf 提取 /etc/resolv.conf 里配置的 DNS 服务器。
//
// Linux 没有可导出的系统级 DNS 缓存（systemd-resolved 不提供 dump 缓存的接口，nscd 只给统计），
// 所以这里采的不是「解析过哪些域名」，而是「域名会被送到哪里解析」。
// 把 nameserver 指向自己控制的服务器是持久化劫持流量的经典手法（T1584.002），
// 它比缓存内容更稳定，也更该出现在现场快照里。
func parseResolvConf(content string) []string {
	var out []string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" && net.ParseIP(f[1]) != nil {
			out = append(out, f[1])
		}
	}
	return out
}

// isPrivateOrLoopback 判断 IP 是否**不是**公网可路由地址：内网、回环、链路本地，
// 以及 IANA 划走的各类特殊用途网段。
//
// 两个消费方问的是同一件事——「这个地址是不是真的在公网上」：DNS 配置分级要用它
// 判断 nameserver 有没有指向外面，浏览器下载记录要用它判断文件是不是从一个公网
// 裸 IP 拉下来的。
//
// 光靠 net.IP.IsPrivate 不够，实机验证时 198.18.0.1 被判成了公网 IP：那是 RFC 2544
// 的基准测试段，也是 Clash / v2rayN 这类代理工具 TUN 虚拟网卡的默认网关——一台开着
// 代理的机器上，本机服务的地址就长这样。同类的还有 100.64.0.0/10：CGNAT 段，
// Tailscale 分配的就是这一段，在内网里同样常见。这些段判错的后果不是少报，
// 而是把一台正常机器上的日常流量整片标成「公网裸 IP」。
func isPrivateOrLoopback(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, n := range nonPublicNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// nonPublicNets net.IP 自带的判断覆盖不到、但同样不在公网上的网段。
//
// 注意 IsPrivate 只认 RFC1918 的三段和 IPv6 的 fc00::/7，下面这些都要自己列。
var nonPublicNets = func() []*net.IPNet {
	cidrs := []string{
		"100.64.0.0/10",   // CGNAT / Tailscale
		"198.18.0.0/15",   // RFC 2544 基准测试段，代理工具 TUN 网卡的默认网关
		"192.0.0.0/24",    // IETF 协议专用
		"192.0.2.0/24",    // TEST-NET-1
		"198.51.100.0/24", // TEST-NET-2
		"203.0.113.0/24",  // TEST-NET-3
		"240.0.0.0/4",     // 保留段
		"192.88.99.0/24",  // 已废弃的 6to4 中继任播段
		"64:ff9b::/96",    // NAT64
		"2001:db8::/32",   // IPv6 文档示例段
		"100::/64",        // IPv6 丢弃前缀
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}()
