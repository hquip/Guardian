package collector

import (
	"fmt"
	"net"
	"path"
	"strings"

	"guardian/collector/forensics"
)

const (
	winExtLSM      = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
	winExtRCM      = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"
	winExtRDP      = "Microsoft-Windows-TerminalServices-RDPClient/Operational"
	winExtSysmon   = "Microsoft-Windows-Sysmon/Operational"
	winExtDefender = "Microsoft-Windows-Windows Defender/Operational"
	winExtTasks    = "Microsoft-Windows-TaskScheduler/Operational"
	winExtWMI      = "Microsoft-Windows-WMI-Activity/Operational"
	winExtCI       = "Microsoft-Windows-CodeIntegrity/Operational"

	winSCMEventFilter       = "SCM Event Log Filter"
	winSCMEventFilterPath   = `__EventFilter.Name="` + winSCMEventFilter + `"`
	winSCMEventConsumer     = "SCM Event Log Consumer"
	winSCMEventConsumerPath = `NTEventLogEventConsumer.Name="` + winSCMEventConsumer + `"`
)

type winExtEvent struct {
	Time     string
	ID       int
	Channel  string
	Provider string
	Msg      string
	Data     map[string]string
}

type winExtFinding struct {
	category string
	score    int
	reason   string
}

var winExtFindings = map[string]map[int]winExtFinding{
	winExtLSM: {
		21: {"RDP 会话登录", 25, ""}, 22: {"RDP Shell 启动", 15, ""},
		23: {"RDP 会话注销", 15, ""}, 24: {"RDP 会话断开", 15, ""}, 25: {"RDP 会话重连", 25, ""},
	},
	winExtRCM: {1149: {"RDP 身份验证", 25, ""}},
	winExtRDP: {1024: {"RDP 客户端连接尝试", 25, ""}},
	winExtDefender: {
		1116: {"Defender 检测到威胁", 85, "Defender 报告威胁"},
		1117: {"Defender 威胁处置", 40, ""},
		5001: {"Defender 实时保护关闭", 85, "实时保护被关闭"},
		5007: {"Defender 配置变更", 35, ""},
	},
	winExtWMI: {
		5857: {"WMI 提供程序启动", 15, ""}, 5858: {"WMI 操作错误", 15, ""},
		5859: {"WMI 事件注册", 25, ""}, 5860: {"WMI 临时事件订阅", 30, ""},
		5861: {"WMI 永久事件订阅", 85, "永久事件消费者绑定可用于持久化"},
	},
	winExtCI: {
		3004: {"代码完整性校验失败", 55, ""}, 3033: {"代码签名级别不满足", 55, ""},
		3034: {"代码签名审计", 35, ""}, 3076: {"应用控制审计", 40, ""},
		3077: {"应用控制阻止", 65, ""},
	},
}

func winEvidencePath(s string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), `/`, `\`))
}

func winEvidenceBase(s string) string {
	return path.Base(strings.ReplaceAll(winEvidencePath(s), `\`, "/"))
}

func winEvidenceWritable(s string) bool {
	s = winEvidencePath(s)
	for _, marker := range []string{`\users\`, `\appdata\`, `\temp\`, `\downloads\`, `\programdata\`, `%temp%`, `%tmp%`, `%appdata%`, `%localappdata%`, `%userprofile%`} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return strings.HasPrefix(strings.Trim(s, `"`), `\\`)
}

func winExtSysmonFinding(e winExtEvent) winExtFinding {
	d := e.Data
	image := d["Image"]
	switch e.ID {
	case 1:
		if winExtSuspiciousCommand(image+" "+d["CommandLine"]) || forensics.MatchAttackTool(winEvidenceBase(image)) != "" {
			return winExtFinding{"Sysmon 可疑进程", 75, "进程命中可疑工具或命令特征"}
		}
		if winEvidenceWritable(image) {
			return winExtFinding{"Sysmon 可疑进程", 35, "进程位于常见可写目录"}
		}
	case 3, 22:
		if forensics.MatchAttackTool(winEvidenceBase(image)) != "" || winEvidenceWritable(image) {
			score := 45
			if e.ID == 3 {
				if ip := net.ParseIP(d["DestinationIp"]); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
					score = 25
				}
			}
			return winExtFinding{"Sysmon 可疑网络或 DNS 活动", score, "可疑进程发起网络活动"}
		}
	case 7:
		if winEvidenceWritable(d["ImageLoaded"]) && !strings.EqualFold(d["Signed"], "true") {
			return winExtFinding{"Sysmon 可疑模块加载", 55, "从常见可写目录加载未经验证的模块"}
		}
	case 8:
		if winEvidenceBase(d["TargetImage"]) == "lsass.exe" {
			return winExtFinding{"Sysmon LSASS 远程线程", 90, "其他进程在 LSASS 中创建远程线程"}
		}
		return winExtFinding{"Sysmon 远程线程", 65, "跨进程创建远程线程"}
	case 10:
		if winEvidenceBase(d["TargetImage"]) == "lsass.exe" {
			return winExtFinding{"Sysmon LSASS 访问", 65, "其他进程访问 LSASS"}
		}
	case 11:
		target := winEvidencePath(d["TargetFilename"])
		if strings.Contains(target, `\start menu\programs\startup\`) ||
			(winEvidenceWritable(target) && forensics.ExecScriptExts[path.Ext(target)]) {
			return winExtFinding{"Sysmon 可疑文件创建", 45, "在自启或常见可写目录创建文件"}
		}
	case 12, 13, 14:
		target := winEvidencePath(d["TargetObject"] + " " + d["NewName"])
		for _, key := range []string{`\currentversion\run`, `\winlogon\`, `\image file execution options\`, `\services\`, `\taskcache\`, `\command processor\autorun`} {
			if strings.Contains(target, key) {
				return winExtFinding{"Sysmon 持久化注册表变动", 50, "注册表变动涉及自启或持久化位置"}
			}
		}
	case 15:
		target := strings.ToLower(d["TargetFilename"])
		if target != "" && !strings.HasSuffix(target, ":zone.identifier") && !strings.HasSuffix(target, ":zone.identifier:$data") {
			return winExtFinding{"Sysmon 备用数据流", 55, "发现非下载区域标记的备用数据流"}
		}
	case 19, 20, 21:
		score := 55
		if e.ID == 21 {
			score = 85
		}
		return winExtFinding{"Sysmon WMI 订阅", score, "记录 WMI 过滤器、消费者或绑定"}
	}
	return winExtFinding{}
}

func winExtSuspiciousCommand(command string) bool {
	for _, sig := range wlCmdSigs {
		if sig.re.MatchString(command) {
			return true
		}
	}
	return false
}

func winExtEventFinding(e winExtEvent) winExtFinding {
	d := e.Data
	switch e.Channel {
	case winExtLSM:
		if address := strings.TrimSpace(d["Address"]); strings.EqualFold(address, "LOCAL") || (address == "" && e.ID != 23) {
			return winExtFinding{}
		}
	case "Security":
		switch e.ID {
		case 4624:
			switch d["LogonType"] {
			case "3":
				if user := strings.TrimSpace(d["TargetUserName"]); user != "" && user != "-" && !strings.HasSuffix(user, "$") {
					return winExtFinding{"网络登录", 20, ""}
				}
			case "9":
				return winExtFinding{"NewCredentials 登录", 55, "独立网络凭据登录（例如 RunAs /netonly）"}
			}
		case 4768:
			return winExtFinding{"Kerberos TGT 请求", 15, ""}
		case 4769:
			switch strings.ToLower(strings.TrimSpace(d["TicketEncryptionType"])) {
			case "0x17", "23":
				if status := strings.TrimSpace(d["Status"]); status == "" || status == "0" || strings.EqualFold(status, "0x0") {
					return winExtFinding{"Kerberos RC4 服务票据", 60, "使用 RC4 的服务票据，需排查 Kerberoasting 或旧应用"}
				}
			}
			return winExtFinding{"Kerberos 服务票据请求", 15, ""}
		}
	case winExtSysmon:
		return winExtSysmonFinding(e)
	case winExtWMI:
		if e.ID == 5861 &&
			strings.TrimPrefix(winEvidencePath(d["Namespace"]), `\\.\`) == `root\subscription` &&
			strings.EqualFold(strings.TrimSpace(d["ESS"]), winSCMEventFilter) &&
			strings.EqualFold(strings.TrimSpace(d["CONSUMER"]), `NTEventLogEventConsumer="`+winSCMEventConsumer+`"`) {
			return winExtFinding{"WMI 永久事件订阅", 15, "Windows 服务控制管理器内置事件日志订阅"}
		}
	case winExtTasks:
		if e.ID == 106 || e.ID == 140 || e.ID == 200 {
			name := winEvidencePath(d["TaskName"])
			if action := d["ActionName"]; winEvidenceWritable(action) || winExtSuspiciousCommand(action) || forensics.MatchAttackTool(winEvidenceBase(action)) != "" {
				return winExtFinding{"计划任务可疑操作", 70, "任务动作引用可疑工具或常见可写目录"}
			}
			if name != "" && !strings.HasPrefix(name, `\microsoft\windows\`) {
				return winExtFinding{"非 Windows 内置计划任务", 40, "任务不在 Windows 内置任务目录"}
			}
		}
	case "Application":
		switch e.Provider {
		case "MsiInstaller":
			switch e.ID {
			case 1033, 1034, 1040, 1042:
				return winExtFinding{"MSI 安装事务", 20, ""}
			}
		case "Application Error", "Windows Error Reporting", "Application Hang":
			if e.ID == 1000 || e.ID == 1001 || e.ID == 1002 {
				return winExtFinding{"应用程序崩溃或挂起", 25, ""}
			}
		}
	}
	return winExtFindings[e.Channel][e.ID]
}

func scoreWinExtEvents(events []winExtEvent) []EventLogItem {
	var out []EventLogItem
	seen := make(map[[3]string]bool)
	type failures struct {
		first winExtEvent
		count int
	}
	failed := make(map[int]failures)
	ntlmSeen := make(map[[2]string]bool)
	for _, e := range events {
		if e.Channel == "Security" && (e.ID == 4771 || e.ID == 4776) {
			status := strings.TrimSpace(e.Data["Status"])
			if e.ID == 4776 {
				switch strings.ToLower(status) {
				case "":
					continue
				case "0", "0x0", "0x00000000":
					user := strings.TrimSpace(e.Data["TargetUserName"])
					workstation := strings.TrimSpace(e.Data["Workstation"])
					key := [2]string{strings.ToLower(user), strings.ToLower(workstation)}
					if user != "" && user != "-" && !strings.HasSuffix(user, "$") && !ntlmSeen[key] {
						ntlmSeen[key] = true
						detail := fmt.Sprintf("账号=%s，工作站=%s", user, workstation)
						out = append(out, winExtLogItem(e, winExtFinding{"NTLM 凭据验证成功", 30, "NTLM 验证成功；可结合其他证据排查哈希传递，单条事件不能证明攻击"}, detail))
					}
					continue
				}
			}
			f := failed[e.ID]
			if f.count == 0 {
				f.first = e
			}
			f.count++
			failed[e.ID] = f
			continue
		}
		f := winExtEventFinding(e)
		if f.category == "" {
			continue
		}
		if e.Channel == "Security" && e.ID == 4624 && e.Data["LogonType"] == "3" {
			ip := strings.TrimSpace(e.Data["IpAddress"])
			if parsed := net.ParseIP(ip); parsed != nil {
				ip = parsed.String()
			}
			key := [3]string{e.Data["TargetDomainName"], strings.TrimSpace(e.Data["TargetUserName"]), ip}
			for i := range key {
				key[i] = strings.ToLower(key[i])
			}
			if seen[key] {
				continue
			}
			seen[key] = true
		}
		detail := strings.TrimSpace(strings.NewReplacer("\r\n", " | ", "\n", " | ", "\r", " | ").Replace(e.Msg))
		var fields []string
		for _, key := range []string{"TargetDomainName", "TargetUserName", "ServiceName", "IpAddress", "TicketEncryptionType", "User", "Address", "SessionID", "Param1", "Param2", "Param3", "TaskName", "ActionName", "Image", "ImageLoaded", "SourceImage", "TargetImage", "TargetObject", "TargetFilename", "DestinationIp", "QueryName"} {
			if val := e.Data[key]; val != "" {
				fields = append(fields, key+"="+val)
			}
		}
		if len(fields) > 0 {
			detail = strings.Join(fields, "，") + " | " + detail
			detail = strings.TrimSuffix(detail, " | ")
		}
		out = append(out, winExtLogItem(e, f, detail))
	}
	for _, id := range []int{4771, 4776} {
		f := failed[id]
		if f.count == 0 {
			continue
		}
		category := "Kerberos 预认证失败"
		if id == 4776 {
			category = "NTLM 认证失败"
		}
		score := 20
		if f.count >= 20 {
			score = 70
		} else if f.count >= 5 {
			score = 45
		}
		detail := fmt.Sprintf("%s共 %d 次；最近账号=%s，来源=%s%s，状态=%s", category, f.count, f.first.Data["TargetUserName"], f.first.Data["IpAddress"], f.first.Data["Workstation"], f.first.Data["Status"])
		out = append(out, winExtLogItem(f.first, winExtFinding{category, score, detail}, detail))
	}
	return out
}

func winExtLogItem(e winExtEvent, f winExtFinding, detail string) EventLogItem {
	item := EventLogItem{Time: e.Time, Channel: e.Channel, EventID: e.ID, Category: f.category, Detail: detail}
	var r riskAccumulator
	if f.reason == "" {
		f.reason = f.category
	}
	r.add(f.score, f.reason)
	item.RiskLevel, item.RiskScore, item.RiskReasons = r.result()
	return item
}
