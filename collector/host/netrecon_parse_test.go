package host

import (
	"runtime"
	"strings"
	"testing"

	"guardian/collector/shared"
)

// 样本取自真实 /proc 输出（字段数、空白对齐、行尾都照抄），因为解析靠的是 Fields 索引，
// 用手写的简化样本测过了不代表能吃下真机格式。

const sampleProcNetTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 18542 1 ffff8e0c4b8a8000 100 0 0 10 0
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 25631 1 ffff8e0c4b8a8740 100 0 0 10 0
   2: 0100007F:8AE2 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 25632 1 ffff8e0c4b8a9000 100 0 0 10 0
`

const sampleProcNetTCP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22314 1 ffff8e0c4b1e0000 100 0 0 10 0
   1: 00000000000000000000000001000000:1F91 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22315 1 ffff8e0c4b1e0740 100 0 0 10 0
`

const sampleProcNetUDP = `   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  123: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 20154 2 ffff8e0c4b1e2000 0
  456: 0100007F:0035 0201A8C0:0035 07 00000000:00000000 00:00000000 00000000     0        0 20155 2 ffff8e0c4b1e2740 0
`

// TestParseHexAddr 守字节序。这是本文件里唯一「错了也不会报错」的地方：
// 把 0100007F 顺读成 1.0.0.127 得到的仍是一个合法 IP，报告照样生成，只是每一行都是错的。
func TestParseHexAddr(t *testing.T) {
	cases := []struct {
		in       string
		wantIP   string
		wantPort uint32
		wantOK   bool
	}{
		{"0100007F:1F90", "127.0.0.1", 8080, true},
		{"00000000:0016", "0.0.0.0", 22, true},
		{"0201A8C0:0035", "192.168.1.2", 53, true},
		{"00000000000000000000000001000000:1F91", "::1", 8081, true},
		{"00000000000000000000000000000000:0050", "::", 80, true},
		// 长度不对的地址宁可整条丢弃，也不要猜：猜错会产出一个看起来正常的假 IP。
		{"0100:0016", "", 0, false},
		{"ZZZZZZZZ:0016", "", 0, false},
		{"0100007F", "", 0, false},
		{"0100007F:ZZZZ", "", 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			ip, port, ok := shared.ParseHexAddr(tc.in)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if ip != tc.wantIP || port != tc.wantPort {
				t.Errorf("= %s:%d, want %s:%d", ip, port, tc.wantIP, tc.wantPort)
			}
		})
	}
}

func TestParseProcNetSockOnlyListen(t *testing.T) {
	got := shared.ParseProcNetSock(sampleProcNetTCP, "tcp")
	if len(got) != 2 {
		t.Fatalf("应只返回 2 条 LISTEN，得到 %d 条: %+v", len(got), got)
	}
	if got[0].Addr != "0.0.0.0" || got[0].Port != 22 || got[0].Inode != 18542 || got[0].UID != 0 {
		t.Errorf("第 1 条 = %+v，期望 0.0.0.0:22 inode=18542 uid=0", got[0])
	}
	if got[1].Addr != "127.0.0.1" || got[1].Port != 8080 || got[1].Inode != 25631 || got[1].UID != 1000 {
		t.Errorf("第 2 条 = %+v，期望 127.0.0.1:8080 inode=25631 uid=1000", got[1])
	}
	// st=01 的 ESTABLISHED 必须被排除：它是会话，不是监听面。
	for _, e := range got {
		if e.Port == 35554 {
			t.Error("已建立连接的套接字被当成了监听端口")
		}
	}
}

func TestParseProcNetSockIPv6(t *testing.T) {
	got := shared.ParseProcNetSock(sampleProcNetTCP6, "tcp6")
	if len(got) != 2 {
		t.Fatalf("want 2, got %d: %+v", len(got), got)
	}
	if got[0].Addr != "::" || got[0].Port != 80 {
		t.Errorf("= %+v, want [::]:80", got[0])
	}
	if got[1].Addr != "::1" || got[1].Port != 8081 {
		t.Errorf("= %+v, want [::1]:8081", got[1])
	}
}

// TestParseProcNetSockUDP 守 UDP 的判定方式。UDP 没有 LISTEN 状态（这些行的 st 都是 07），
// 按 TCP 的规则筛会一条不剩，整个 UDP 监听面静默消失——DNS/DHCP 后门就藏在这里。
func TestParseProcNetSockUDP(t *testing.T) {
	got := shared.ParseProcNetSock(sampleProcNetUDP, "udp")
	if len(got) != 1 {
		t.Fatalf("应只返回 1 条未连接的 UDP，得到 %d 条: %+v", len(got), got)
	}
	if got[0].Addr != "0.0.0.0" || got[0].Port != 68 {
		t.Errorf("= %+v, want 0.0.0.0:68", got[0])
	}
}

func TestParseProcNetARP(t *testing.T) {
	const sample = `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        eth0
10.0.0.5         0x1         0x2         de:ad:be:ef:00:11     *        ens33
notanip          0x1         0x2         de:ad:be:ef:00:22     *        ens33
`
	got := parseProcNetARP(sample)
	if len(got) != 3 {
		t.Fatalf("want 3（表头与非法 IP 应跳过），got %d: %+v", len(got), got)
	}
	if got[0].IP != "192.168.1.1" || got[0].MAC != "aa:bb:cc:dd:ee:ff" || got[0].Device != "eth0" {
		t.Errorf("第 1 条 = %+v", got[0])
	}
	// Flags=0x0 是未完成条目，HW address 字段是占位的全零。原样报出来会让人以为
	// 真有台设备的 MAC 是 00:00:00:00:00:00，所以这里必须清空、由上层改写描述。
	if got[1].MAC != "" {
		t.Errorf("未完成的 ARP 条目应清空 MAC，得到 %q", got[1].MAC)
	}
	if got[2].Device != "ens33" {
		t.Errorf("第 3 条设备名 = %q, want ens33", got[2].Device)
	}
}

func TestParseResolvConf(t *testing.T) {
	const sample = `# Generated by NetworkManager
nameserver 192.168.1.1
nameserver 8.8.8.8
search example.com
options edns0
; 这是注释
nameserver notanip
nameserver
`
	got := parseResolvConf(sample)
	want := []string{"192.168.1.1", "8.8.8.8"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("= %v, want %v", got, want)
	}
}

func TestIsPrivateOrLoopback(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "192.168.0.1", "172.16.5.5", "::1", "169.254.1.1", "0.0.0.0"} {
		if !shared.IsPrivateOrLoopback(ip) {
			t.Errorf("%s 应判为内网/回环", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"} {
		if shared.IsPrivateOrLoopback(ip) {
			t.Errorf("%s 应判为公网", ip)
		}
	}
	if shared.IsPrivateOrLoopback("notanip") {
		t.Error("非法 IP 不应判为内网")
	}
}

// TestCollectNetReconNotStubbed 守构建标签。这个维度之前在 Linux 上被
// //go:build !windows 的空壳吃掉，界面显示 0 条而没有任何报错。
// 任何一台机器都至少有一个监听端口，返回空就说明标签又被写回了排除 linux 之外的形式。
func TestCollectNetReconNotStubbed(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skipf("%s 上本维度确实未实现", runtime.GOOS)
	}
	if got := CollectNetRecon(); len(got) == 0 {
		t.Errorf("%s 上 CollectNetRecon 返回空，疑似编译进了空壳实现", runtime.GOOS)
	}
}
