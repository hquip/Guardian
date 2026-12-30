package host

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"guardian/collector/forensics"
	"guardian/collector/shared"
	"guardian/model"
)

const (
	WinPipeCategory = "可疑命名管道"
	WinDLLCategory  = "未签名DLL加载"
)

var winPipePatterns = []struct {
	pattern *regexp.Regexp
	tool    string
	score   int
}{
	{regexp.MustCompile(`^(msse-[a-z0-9_-]+-server|msagent_.+|postex(_ssh)?_.+|status_[a-f0-9]+|mojo\.5688\.8052\..+|dsernamepipe|searchtextharvester)$`), "Cobalt Strike", 65},
	{regexp.MustCompile(`^(status_.+|win_svc(_.+)?|ntsvcs[0-9a-f_-]*|scerpc[0-9a-f_-]*)$`), "Cobalt Strike 兼容（也可能为系统或应用管道）", 30},
	{regexp.MustCompile(`^(meterpreter.*|metsrv.*|msf-[a-z0-9_-]+)$`), "Meterpreter", 65},
	{regexp.MustCompile(`^psexesvc(?:$|[-_].+)`), "PsExec", 45},
	{regexp.MustCompile(`^(remcom.*|csexec.*|impacket.*|smbexec.*)$`), "Impacket / RemCom / CSExec", 55},
	{regexp.MustCompile(`^atsvc$`), "Impacket / Windows 计划任务兼容", 25},
	{regexp.MustCompile(`^(sliver(?:$|[-_].+)|brute[-_ ]?ratel.*|badger[-_].+|sharphound.*|bloodhound.*)$`), "Sliver / Brute Ratel / SharpHound", 55},
}

func AnalyzeNamedPipes(pipes []string) []model.PersistenceItem {
	seen := map[string]bool{}
	var out []model.PersistenceItem
	for _, pipe := range pipes {
		name := strings.ReplaceAll(strings.TrimSpace(pipe), "/", `\`)
		key := strings.ToLower(name)
		for _, prefix := range []string{`\\.\pipe\`, `\\?\pipe\`, `\device\namedpipe\`, `\pipe\`} {
			if strings.HasPrefix(key, prefix) {
				name, key = name[len(prefix):], key[len(prefix):]
				break
			}
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		for _, pattern := range winPipePatterns {
			if pattern.pattern.MatchString(key) {
				it := model.PersistenceItem{Category: WinPipeCategory, Name: name, Location: `\\.\pipe\` + name}
				var rr shared.RiskAccumulator
				rr.Add(pattern.score, "命名管道匹配 "+pattern.tool+" 特征；需结合管道所有者和其他证据核实")
				it.RiskLevel, it.RiskScore, it.RiskReasons = rr.Result()
				out = append(out, it)
				break
			}
		}
	}
	return out
}

type LoadedDLLInfo struct {
	PID                                           int32
	ProcessName, DLLPath, SignatureStatus, Signer string
}

func sensitiveDLLProcess(name string) bool {
	switch strings.TrimSuffix(strings.ToLower(forensics.WinBase(name)), ".exe") {
	case "lsass", "svchost", "explorer", "services", "winlogon", "csrss", "smss", "spoolsv", "taskhostw", "dllhost":
		return true
	}
	return false
}

func AnalyzeLoadedDLLs(entries []LoadedDLLInfo) []model.PersistenceItem {
	var out []model.PersistenceItem
	for _, row := range entries {
		status := strings.TrimSpace(row.SignatureStatus)
		if forensics.WinSuffix(row.DLLPath) != ".dll" || status == "" || strings.EqualFold(status, "Valid") {
			continue
		}
		// A failed signature check is not evidence of an unsigned DLL.
		if strings.EqualFold(status, "UnknownError") || strings.EqualFold(status, "NotSupportedFileFormat") {
			continue
		}
		var rr shared.RiskAccumulator
		if sensitiveDLLProcess(row.ProcessName) {
			rr.Add(45, "敏感系统进程加载了未通过 Authenticode 验证的 DLL")
		}
		if forensics.AmcacheSuspicious(row.DLLPath) {
			rr.Add(40, "未通过 Authenticode 验证的 DLL 位于可疑目录")
		}
		if rr.Score == 0 {
			continue
		}
		detail := fmt.Sprintf("%s (PID %d)；签名状态: %s", row.ProcessName, row.PID, status)
		if row.Signer != "" {
			detail += "；签名者: " + row.Signer
		}
		it := model.PersistenceItem{Category: WinDLLCategory, Name: forensics.WinBase(row.DLLPath), Command: detail, Location: row.DLLPath}
		it.RiskLevel, it.RiskScore, it.RiskReasons = rr.Result()
		out = append(out, it)
	}
	return out
}

type WinUDPRow struct {
	LocalAddress             string
	LocalPort, OwningProcess int
	ProcessName, ProcessPath string
}

func ParseWinUDPListeners(rows []WinUDPRow) []model.NetReconItem {
	var out []model.NetReconItem
	for _, row := range rows {
		addr, err := netip.ParseAddr(row.LocalAddress)
		if err != nil || row.LocalPort < 1 || row.LocalPort > 65535 {
			continue
		}
		it := model.NetReconItem{Kind: "UDP", Value: net.JoinHostPort(addr.String(), strconv.Itoa(row.LocalPort)), RiskLevel: model.RiskInfo,
			Detail: fmt.Sprintf("PID %d %s %s", row.OwningProcess, row.ProcessName, row.ProcessPath)}
		if forensics.AmcacheSuspicious(row.ProcessPath) {
			winNetRisk(&it, model.RiskMedium, "UDP 端点所属进程来自可疑目录")
		}
		switch row.LocalPort {
		case 1194, 3544, 4444, 4500, 5555, 9050, 1080, 51820:
			if row.ProcessPath != "" && !matchWinSystemNetworkPath(row.ProcessPath) && !addr.IsLoopback() {
				winNetRisk(&it, model.RiskLow, "非系统程序绑定常用于隧道或远控的 UDP 端口；核实是否为授权服务")
			}
		}
		out = append(out, it)
	}
	return out
}

func matchWinSystemNetworkPath(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "/", `\`))
	return strings.Contains(p, `:\windows\system32\`) || strings.Contains(p, `:\windows\syswow64\`)
}

func winNetRisk(it *model.NetReconItem, level model.RiskLevel, reason string) {
	if shared.RiskRank(level) > shared.RiskRank(it.RiskLevel) {
		it.RiskLevel = level
	}
	it.RiskReasons = append(it.RiskReasons, reason)
}

type WinRouteRow struct {
	DestinationPrefix, NextHop, InterfaceAlias string
	RouteMetric                                int
}

var winTunnelRoute = regexp.MustCompile(`(?i)(^|[^\pL\pN])(?:tun\d*|tap\d*|wg\d*|tailscale|frp|chisel|wireguard|wintun)(?:$|[^\pL\pN])`)

func ParseWinRoutes(rows []WinRouteRow) []model.NetReconItem {
	type gateway struct {
		addr  netip.Addr
		iface string
	}
	defaults := map[int]map[gateway]bool{32: {}, 128: {}}
	defaultIndexes := map[int][]int{}
	var out []model.NetReconItem
	for _, row := range rows {
		dest, err := netip.ParsePrefix(row.DestinationPrefix)
		gw, gwErr := netip.ParseAddr(row.NextHop)
		if err != nil || gwErr != nil || dest.Addr().BitLen() != gw.BitLen() {
			continue
		}
		it := model.NetReconItem{Kind: "Route", Value: dest.String(), Detail: fmt.Sprintf("下一跳 %s；接口 %s；metric %d", gw, row.InterfaceAlias, row.RouteMetric), RiskLevel: model.RiskInfo}
		if dest.Bits() == 0 && !gw.IsUnspecified() {
			key := gateway{addr: gw}
			if gw.Is6() && gw.IsLinkLocalUnicast() {
				key = gateway{addr: gw.WithZone(""), iface: row.InterfaceAlias}
			}
			defaults[gw.BitLen()][key] = true
			defaultIndexes[gw.BitLen()] = append(defaultIndexes[gw.BitLen()], len(out))
			if gw.Is6() && !gw.IsLinkLocalUnicast() && !gw.IsLoopback() && !gw.IsMulticast() {
				winNetRisk(&it, model.RiskLow, "IPv6 默认路由使用非链路本地下一跳；核实静态或隧道路由配置")
			}
		}
		if !gw.IsUnspecified() && (gw.IsLoopback() || gw.IsMulticast() || gw.Is4() && gw.IsLinkLocalUnicast() ||
			(dest.Bits() == dest.Addr().BitLen() && shared.IsPublicIP(dest.Addr().String()) && shared.IsPublicIP(gw.String()))) {
			winNetRisk(&it, model.RiskLow, "路由下一跳或公网主机静态路由异常；核实来源")
		}
		if winTunnelRoute.MatchString(row.InterfaceAlias) {
			winNetRisk(&it, model.RiskLow, "路由关联 VPN/隧道接口；核实是否为授权服务")
		}
		out = append(out, it)
	}
	for bits, indexes := range defaultIndexes {
		if len(defaults[bits]) <= 1 {
			continue
		}
		family := "IPv4"
		if bits == 128 {
			family = "IPv6"
		}
		for _, i := range indexes {
			winNetRisk(&out[i], model.RiskLow, "存在多个不同的 "+family+" 默认网关；核实多网卡或 VPN 的预期配置")
		}
	}
	return out
}

type WinSMBSessionRow struct {
	ClientComputerName, ClientUserName string
	NumOpens                           int
}

type WinSMBOpenFileRow struct {
	ClientComputerName, ClientUserName, Path, ShareRelativePath string
}

func ParseWinSMBSessions(sessions []WinSMBSessionRow, openFiles []WinSMBOpenFileRow) []model.NetReconItem {
	var out []model.NetReconItem
	newItem := func(client, user, detail string) model.NetReconItem {
		client = strings.TrimLeft(strings.TrimSpace(client), `\`)
		it := model.NetReconItem{Kind: "SMB", Value: client, Detail: "账号 " + user + "；" + detail, RiskLevel: model.RiskInfo}
		addr, err := netip.ParseAddr(strings.Trim(client, "[]"))
		if err == nil && shared.IsPublicIP(addr.Unmap().String()) {
			winNetRisk(&it, model.RiskMedium, "SMB 客户端使用外部 IP")
		}
		account := strings.ToLower(forensics.WinBase(strings.SplitN(user, "@", 2)[0]))
		switch account {
		case "administrator", "system", "管理员":
			winNetRisk(&it, model.RiskLow, "SMB 使用内置高权限账户；核实授权")
		}
		return it
	}
	for _, row := range sessions {
		if row.ClientComputerName != "" {
			out = append(out, newItem(row.ClientComputerName, row.ClientUserName, fmt.Sprintf("打开对象 %d", row.NumOpens)))
		}
	}
	for _, row := range openFiles {
		if row.ClientComputerName == "" || (row.Path == "" && row.ShareRelativePath == "") {
			continue
		}
		it := newItem(row.ClientComputerName, row.ClientUserName, "打开文件 "+row.Path+"；共享相对路径 "+row.ShareRelativePath)
		for _, path := range []string{row.ShareRelativePath, row.Path} {
			parts := strings.FieldsFunc(strings.ToUpper(path), func(r rune) bool { return r == '\\' || r == '/' })
			if len(parts) < 1 {
				continue
			}
			i := 0
			if strings.HasPrefix(path, `\\`) && len(parts) >= 2 {
				i = 1
			}
			if parts[i] == "ADMIN$" || parts[i] == "C$" || parts[i] == "IPC$" || parts[i] == "SYSVOL" {
				winNetRisk(&it, model.RiskMedium, "访问管理共享或 SYSVOL；核实授权及横向移动迹象")
				break
			}
		}
		out = append(out, it)
	}
	return out
}
