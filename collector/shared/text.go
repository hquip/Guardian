package shared

import (
	"net"
	"path/filepath"
	"runtime"
	"strings"
)

func Itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// ContainsIP matches a whole address in normalized text.
func ContainsIP(text, ip string) bool {
	if ip == "" {
		return false
	}
	v6 := strings.Contains(ip, ":")
	ipChar := func(c byte) bool {
		if c >= '0' && c <= '9' {
			return true
		}
		if v6 {
			return c == ':' || c >= 'a' && c <= 'f'
		}
		return c == '.'
	}
	for start := 0; start < len(text); {
		i := strings.Index(text[start:], ip)
		if i < 0 {
			return false
		}
		i += start
		end := i + len(ip)
		if (i == 0 || !ipChar(text[i-1])) && (end == len(text) || !ipChar(text[end])) {
			return true
		}
		start = i + 1
	}
	return false
}

func CleanLine(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(s, "\t", " "))
}

// IsAllDigitsStr 判断字符串是否全为数字。
func IsAllDigitsStr(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// DedupPaths 去重并剔除空串，保持原有顺序。
//
// 顺序要稳：固定路径排在发现路径之前，命中上限时先报的是最可能有价值的那几个文件。
func DedupPaths(groups ...[]string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, g := range groups {
		for _, p := range g {
			if p == "" {
				continue
			}
			key := PathKey(p)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, p)
		}
	}
	return out
}

// PathKey 生成用于路径去重的键。
//
// 大小写不能一律 ToLower：Linux 上 error.log 与 Error.log 是磁盘上两个不同的文件，
// 都可能是真日志，一律小写会静默丢掉其中一条证据线。Windows / macOS 反过来——
// 同一个文件以不同大小写出现是常态（固定路径清单里的手写字面量 vs. ReadDir 返回的
// 磁盘真名），区分大小写就会把同一个文件扫两遍、报两条一模一样的证据。
func PathKey(p string) string {
	c := filepath.Clean(p)
	if runtime.GOOS == "linux" {
		return c
	}
	return strings.ToLower(c)
}

// IsPrivateOrLoopback 判断 IP 是否**不是**公网可路由地址：内网、回环、链路本地，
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
func IsPrivateOrLoopback(s string) bool {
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
