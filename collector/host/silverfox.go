package host

import (
	"strconv"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

// silverFoxTag 银狐木马命中标记前缀（summarize 统计与前端横幅都靠它识别）。
const SilverFoxTag = "疑似银狐木马(ValleyRAT/Winos)"

// silverFoxMarkers 银狐家族（ValleyRAT / Winos / Silver Fox）在落地文件、模块、
// 计划任务、服务、注册表键上的稳定特征（小写子串匹配）。来源：多家威胁情报 2026。
var silverFoxMarkers = []string{
	// 落地文件 / 释放路径
	"cfserversoftwaredistribution", "windowsevent.exe",
	`\programdata\microsoft\system\system.exe`, "create_cfserver_task",
	"trvepath", `\public\documents\windowsdata`,
	"上线模块.dll", "登录模块.dll", "上线模块", "登录模块",
	"sscronet.dll", "tier0.dll", "mpclient.dat", "autorecoverdat.dll",
	"tbcore3u.dll", "oksave.exe", "profiler.json", "gpucache.xml",
	"clientsetup.exe", // <ip>ClientSetup.exe，RMM 文件名传 C2
	// 计划任务 / 服务 / 注册表键
	"microsoftcfserverupdatetaskmachinecore", "wbemscripting.swbemlocator",
	"ipdates_info", "kernelquick", `classes\mscfile\shell\open\command`,
	`console\1`, "d33f351a4aeea5e608853d1a56661059",
}

// silverFoxDomains 已知 C2 / 仿冒分发域名（会轮换，作为辅助命中；完整轮换清单建议走 IOC 导入）。
var silverFoxDomains = []string{
	"jun88online.com", "greathomegear.com", "tamei.cyou", "sgaporein.xyz",
	"uiwszxc.xyz", "zhenkinyszd.host", "irdtci.hk.cn", "irassg.cn", "cbicgov.com",
	"irdghk.xyz", "anizom.com", "karlost.club", "ntpckj.com", "teamscn.com", "xqwmwru.top",
	"sunflowers-remote.com", // 仿冒「向日葵远程」分发站（银狐情报库）
}

// silverFoxIPs 已知 C2 IP（会轮换，作为辅助命中）。
var silverFoxIPs = map[string]bool{
	"206.238.220.215": true, "154.9.24.93": true, "154.82.85.102": true,
	"161.248.15.109": true, "192.151.255.215": true, "149.115.250.19": true,
	"149.115.52.91": true, "8.217.244.40": true, "154.82.85.79": true,
	"118.107.44.219": true, "43.250.172.42": true, "202.146.222.208": true,
	"103.183.3.10": true, "185.74.222.152": true, "154.39.255.141": true,
	"134.122.128.131": true, "8.217.60.40": true, "108.187.7.15": true,
}

// silverFoxPorts 银狐常见的非常规 C2 端口（443/80/8080 太常见，不单独判定）。
var silverFoxPorts = map[uint32]bool{447: true, 448: true, 8917: true, 18852: true}

// AnnotateSilverFox 在一次扫描结果上比对银狐家族特征，命中项升为高危并标注，返回强命中数。
func AnnotateSilverFox(res *model.ScanResult) int {
	if res == nil {
		return 0
	}
	hits := 0
	markHigh := func(level *model.RiskLevel, score *int, reasons *[]string, why string) {
		*reasons = append([]string{"⚠ " + SilverFoxTag + "：" + why}, *reasons...)
		*score += 100
		*level = model.RiskHigh
		hits++
	}
	softBump := func(level *model.RiskLevel, score *int, reasons *[]string, add int, why string) {
		*reasons = append([]string{"疑似银狐特征：" + why}, *reasons...)
		*score += add
		if lv := shared.LevelFromScore(*score); shared.RiskRank(lv) > shared.RiskRank(*level) {
			*level = lv
		}
	}

	for i := range res.Processes {
		p := &res.Processes[i]
		hay := strings.ToLower(p.Name + " " + p.Exe + " " + p.Cmdline)
		if m, ok := shared.MatchAny(hay, silverFoxMarkers); ok {
			markHigh(&p.RiskLevel, &p.RiskScore, &p.RiskReasons, "进程命中家族特征: "+m)
		} else if d, ok := shared.MatchAny(hay, silverFoxDomains); ok {
			markHigh(&p.RiskLevel, &p.RiskScore, &p.RiskReasons, "进程关联已知 C2 域名 "+d)
		} else if strings.Contains(hay, "cloudflared") &&
			(strings.Contains(hay, "127.0.0.1:443") || strings.Contains(hay, "localhost:443") || strings.Contains(hay, "trycloudflare") || strings.Contains(hay, "--url")) {
			markHigh(&p.RiskLevel, &p.RiskScore, &p.RiskReasons, "疑似 cloudflared 本地隧道(银狐回连规避检测)")
		}
	}

	for i := range res.Connections {
		c := &res.Connections[i]
		if c.RemoteAddr != "" && silverFoxIPs[c.RemoteAddr] {
			markHigh(&c.RiskLevel, &c.RiskScore, &c.RiskReasons, "外联已知银狐 C2 地址 "+c.RemoteAddr)
		} else if silverFoxPorts[c.RemotePort] && c.RemoteAddr != "" {
			softBump(&c.RiskLevel, &c.RiskScore, &c.RiskReasons, 45, "外联银狐(ValleyRAT)常用 C2 端口 "+strconv.Itoa(int(c.RemotePort)))
		}
	}

	for i := range res.Persistence {
		p := &res.Persistence[i]
		hay := strings.ToLower(p.Name + " " + p.Command + " " + p.Location)
		if m, ok := shared.MatchAny(hay, silverFoxMarkers); ok {
			markHigh(&p.RiskLevel, &p.RiskScore, &p.RiskReasons, "持久化命中家族特征: "+m)
		} else if d, ok := shared.MatchAny(hay, silverFoxDomains); ok {
			markHigh(&p.RiskLevel, &p.RiskScore, &p.RiskReasons, "持久化关联已知 C2 域名 "+d)
		}
	}

	for i := range res.EventLogs {
		e := &res.EventLogs[i]
		if e.SigmaRule != nil {
			continue
		}
		if m, ok := shared.MatchAny(strings.ToLower(e.Detail), silverFoxMarkers); ok {
			markHigh(&e.RiskLevel, &e.RiskScore, &e.RiskReasons, "日志命中家族特征: "+m)
		}
	}

	return hits
}
