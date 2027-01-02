//go:build darwin

package host

import (
	"os"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectNetRecon 采集 macOS 网络现场快照：DNS（scutil / resolv.conf）、ARP 邻居与监听端口。
func CollectNetRecon() []model.NetReconItem {
	const dnsLimit, arpLimit, listenLimit = 25, 50, 150
	src := shared.SourceFor(model.DimNetRecon, "网络现场快照")
	var out []model.NetReconItem
	addSection := func(section string, items []model.NetReconItem, limit int) {
		if len(items) > limit {
			src.HitLimit(section, limit, "网络快照分区条目达到上限")
			items = items[:limit]
		}
		out = append(out, items...)
	}

	// 1. DNS 配置
	var dnsIPs []string
	if dnsOut, err := runDarwinCmd(5*time.Second, "scutil", "--dns"); err == nil {
		dnsIPs = parseDarwinScutilDNS(dnsOut)
		src.Read("scutil --dns", len(dnsIPs), "")
		addSection("DNS", darwinDNSItems(dnsIPs, "macOS scutil --dns 配置的 DNS 服务器"), dnsLimit)
	} else {
		src.Unavailable("scutil --dns", "无法执行 scutil --dns: "+err.Error())
		if data, rerr := os.ReadFile("/etc/resolv.conf"); rerr == nil {
			dnsIPs = parseResolvConf(string(data))
			src.Read("/etc/resolv.conf", len(dnsIPs), "")
			addSection("DNS", darwinDNSItems(dnsIPs, "/etc/resolv.conf 配置的 DNS 服务器"), dnsLimit)
		} else {
			src.RecordFileErr("/etc/resolv.conf", rerr, "")
		}
	}

	// 2. ARP 邻居
	if arpOut, err := runDarwinCmd(5*time.Second, "arp", "-an"); err == nil {
		arpItems := parseDarwinARP(arpOut)
		src.Read("arp -an", len(arpItems), "")
		addSection("ARP", arpItems, arpLimit)
	} else {
		src.Unavailable("arp -an", "无法读取 ARP 表: "+err.Error())
	}

	// 3. 监听端口
	if lsofOut, err := runDarwinCmd(8*time.Second, "lsof", "-nP", "-iTCP", "-sTCP:LISTEN"); err == nil || strings.Contains(lsofOut, "LISTEN") {
		listenItems := parseDarwinLsofListen(lsofOut)
		src.Read("lsof -nP -iTCP -sTCP:LISTEN", len(listenItems), "")
		addSection("Listen", listenItems, listenLimit)
	} else {
		src.Unavailable("lsof -nP -iTCP -sTCP:LISTEN", "无法枚举监听套接字: "+err.Error())
	}

	return out
}
