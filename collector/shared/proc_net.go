package shared

import (
	"net"
	"strconv"
	"strings"
)

// listenEntry 一条监听中的套接字（来自 /proc/net/{tcp,tcp6,udp,udp6}）。
type ProcNetListener struct {
	Proto string // tcp / tcp6 / udp / udp6
	Addr  string // 本地地址，IPv6 不带方括号
	Port  uint32
	Inode uint64 // 套接字 inode，用于反查持有它的进程
	UID   int    // 套接字属主 UID，-1 表示未解析出
}

// arpEntry 一条 ARP 邻居记录（来自 /proc/net/arp）。

// tcpStateListen 是 /proc/net/tcp 的 st 字段里 TCP_LISTEN 的值（内核 include/net/tcp_states.h）。
// 以十六进制字符串出现，即 "0A"。
const tcpStateListen = 0x0A

// parseProcNetSock 解析 /proc/net/{tcp,tcp6,udp,udp6}，只返回处于监听状态的套接字。
//
// 与 gopsutil 的连接表互补而非重复：gopsutil 走的也是 /proc，但会做名称解析和过滤，
// 两者对不上时说明有东西在中间做了手脚。更重要的是用户态工具（ss/netstat）容易被
// LD_PRELOAD 型 rootkit 挂钩过滤掉指定端口，而这里直读内核导出的原始文本。
//
// proto 决定 UDP 的判定方式：UDP 没有 LISTEN 状态，一个绑定了端口但对端为空的
// UDP 套接字就等价于在监听。
func ParseProcNetSock(content, proto string) []ProcNetListener {
	isUDP := strings.HasPrefix(proto, "udp")
	var out []ProcNetListener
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
		remAddr, remPort, okRem := ParseHexAddr(f[2])
		if isUDP {
			// 已连接的 UDP（对端非空）属于会话，不算监听面。
			if !okRem || remPort != 0 {
				continue
			}
			_ = remAddr
		} else if st != tcpStateListen {
			continue
		}
		addr, port, ok := ParseHexAddr(f[1])
		if !ok {
			continue
		}
		e := ProcNetListener{Proto: proto, Addr: addr, Port: port, UID: -1}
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
func ParseHexAddr(s string) (string, uint32, bool) {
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
