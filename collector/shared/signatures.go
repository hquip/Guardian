package shared

import (
	"net"
	"strings"
)

// minerNames 已知挖矿程序 / 蠕虫挖矿家族的进程名特征（小写匹配）。
var MinerNames = []string{
	"xmrig", "minerd", "cpuminer", "ccminer", "cgminer", "bfgminer",
	"ethminer", "nbminer", "phoenixminer", "lolminer", "t-rex", "gminer",
	"xmr-stak", "nicehash", "kdevtmpfsi", "kinsing", "sysrv", "watchbog",
	"wntkyg", "ddgs", "kworkerds", "xmrigminer", "moneroocean",
}

// suspiciousCmd 命令行里出现即高度可疑的片段（小写匹配）：
// 编码执行、无文件下载执行、反弹 shell、矿池协议等。
var SuspiciousCmd = []string{
	"-enc ", "-encodedcommand", "frombase64string", "iex(", "iex ",
	"invoke-expression", "downloadstring", "downloadfile", "webclient",
	"/dev/tcp/", "bash -i", "sh -i", " -e /bin/", " nc ", " ncat ",
	"mkfifo", "stratum+tcp", "--donate-level", "|bash", "| bash",
	"|sh", "| sh", "base64 -d", "base64 --decode", "certutil -decode",
	"certutil -urlcache", "mshta ", "regsvr32 /s /u /i:", "wget ", "curl ",
	"python -c", "perl -e", "/tmp/.", "chmod +x", "hidden -nop",
	// 勒索病毒：删卷影副本 / 禁用系统恢复 / 清除备份
	"vssadmin delete", "shadowcopy delete", "win32_shadowcopy", "delete shadows",
	"bcdedit /set", "recoveryenabled no", "wbadmin delete", "delete catalog",
	// 横向移动：PsExec / WMI 远程执行 / 远程计划任务
	"psexec", "psexesvc", "paexec", "wmic /node:", "wmic process call create",
	"schtasks /s ", "schtasks /create /s", "evil-winrm", "wmiexec",
	// 防御绕过：关杀软 / 加排除项 / 清日志
	"disablerealtimemonitoring", "add-mppreference -exclusionpath", "disableantispyware",
	"net stop windefend", "sc stop windefend", "set-mppreference", "wevtutil cl",
	"fsutil usn deletejournal",
}

// miningPorts 常见矿池端口（stratum）。
var MiningPorts = map[uint32]bool{
	3333: true, 3334: true, 4444: true, 5555: true, 7777: true,
	9999: true, 14444: true, 45560: true, 5050: true, 1357: true,
}

// SuspiciousListenPorts 常见后门 / C2 / 反弹与绑定 shell / 隧道监听端口。
// 即使仅绑定回环地址（127.0.0.1 / ::1），也常见于本地端口转发、SOCKS 隧道或后门 handler。
var SuspiciousListenPorts = map[uint32]bool{
	1337: true, 4444: true, 4445: true, 5555: true, 6666: true, 6667: true,
	12345: true, 14444: true, 31337: true, 45560: true, 54321: true,
}

// tempDirMarkers 可执行文件落在这些目录通常可疑（小写匹配）。
var TempDirMarkers = []string{
	`\temp\`, `\tmp\`, `\appdata\local\temp`, `\windows\temp`,
	"/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/",
}

// winSystemProcs 关键系统进程名 -> 期望出现在路径里的目录片段（小写）。
// 进程名相符但路径不符 = 伪装系统进程，高危。
var WinSystemProcs = map[string]string{
	"svchost.exe":   `\windows\system32`,
	"lsass.exe":     `\windows\system32`,
	"services.exe":  `\windows\system32`,
	"csrss.exe":     `\windows\system32`,
	"winlogon.exe":  `\windows\system32`,
	"smss.exe":      `\windows\system32`,
	"wininit.exe":   `\windows\system32`,
	"spoolsv.exe":   `\windows\system32`,
	"taskhostw.exe": `\windows\system32`,
	"explorer.exe":  `\windows\`,
}

func MatchAny(haystack string, needles []string) (string, bool) {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return n, true
		}
	}
	return "", false
}

// matchDomain 判断主机名是否属于表里的某个域，命中返回那个域。
//
// 域名不能用 matchAny 这样的纯子串匹配，这是实机验证抓到的：一台正常机器上
// kimi-img.moonshot.cn 被判成了「下载自短链服务 t.cn」——"moonsho[t.cn]" 里
// 确实有这三个字符。同类的还有 "is.gd" 会命中 chris.gdal.example.com、
// "file.io" 会命中 profile.iotdemo.net。这类误报不报错也不崩溃，只是把一条
// 正常下载摆进 high。
//
// 域名是右对齐的层级结构，「属不属于某个域」只有「整段相等，或以 .域名 结尾」
// 这一种正确写法。末尾的根点（"example.com."）先去掉，DNS 结果里会带。
func MatchDomain(host string, domains []string) (string, bool) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return "", false
	}
	for _, d := range domains {
		if h == d || strings.HasSuffix(h, "."+d) {
			return d, true
		}
	}
	return "", false
}

func InTempDir(path string) bool {
	p := strings.ToLower(path)
	for _, m := range TempDirMarkers {
		if strings.Contains(p, m) {
			return true
		}
	}
	return false
}

// isPublicIP 判断是否为公网 IP（排除环回 / 内网 / 链路本地 / 未指定）。
func IsPublicIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	// IPv6 fe00::/8 含 IANA 保留段 fe00::/9（Debian/Ubuntu /etc/hosts 默认 fe00:: ip6-localnet）
	// 与已废弃站点本地 fec0::/10，均非公网路由地址。
	if ip16 := ip.To16(); ip.To4() == nil && ip16 != nil && ip16[0] == 0xfe {
		return false
	}
	return true
}
