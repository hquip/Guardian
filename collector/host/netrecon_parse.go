package host

import (
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"guardian/model"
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

func routeNetItem(route routeEntry) model.NetReconItem {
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
	it := model.NetReconItem{Kind: "Route", Value: route.destination.String(), Detail: detail, RiskLevel: model.RiskInfo}
	var hits []string
	for ip := range silverFoxIPs {
		addr, err := netip.ParseAddr(ip)
		if err == nil && (addr == route.gateway || (route.destination.Bits() > 0 && route.destination.Contains(addr))) {
			hits = append(hits, ip)
		}
	}
	if len(hits) > 0 {
		sort.Strings(hits)
		it.RiskLevel = model.RiskHigh
		it.RiskReasons = []string{SilverFoxTag + "：路由目的网段或网关匹配已知 C2 IP: " + strings.Join(hits, ", ")}
	}
	return it
}

func openFileRisk(target string) (reason string, level model.RiskLevel) {
	if strings.HasPrefix(target, "/memfd:") || strings.HasPrefix(target, "memfd:") {
		return "memfd 匿名内存文件", model.RiskLow
	}
	if !strings.HasPrefix(target, "/") {
		return "", model.RiskInfo
	}
	if strings.HasSuffix(target, " (deleted)") {
		return "文件已删除但进程仍持有", model.RiskLow
	}
	for _, prefix := range []string{"/tmp/", "/var/tmp/", "/dev/shm/"} {
		if strings.HasPrefix(target, prefix) {
			return "临时目录中的打开文件", model.RiskLow
		}
	}
	switch target {
	case "/etc/shadow", "/etc/passwd", "/etc/sudoers":
		return "打开了敏感系统文件，核实进程用途", model.RiskInfo
	}
	if strings.HasPrefix(target, "/etc/ssh/") || strings.HasPrefix(target, "/etc/sudoers.d/") || strings.Contains(target, "/.ssh/") {
		return "打开了敏感配置或 SSH 文件，核实进程用途", model.RiskInfo
	}
	return "", model.RiskInfo
}

// 本文件只放 /proc/net/* 的纯解析逻辑，不带平台标签、不碰文件系统。
// 拆出来的理由和 buildinfo.parseVCS 一样：解析结果的正确性靠样本数据验证最扎实，
// 而 /proc 的内容在开发机上无法构造（Windows 上根本没有），把解析留在读文件的函数里
// 等于这段代码永远只能靠上真机碰运气。分开之后两个平台都能跑这些测试。

type arpEntry struct {
	IP     string
	MAC    string
	Device string
}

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
