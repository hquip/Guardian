package scan

import (
	"fmt"
	"net/netip"
	"path"
	"sort"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	exfilCategory      = "数据外泄研判"
	ddosVictimCategory = "DDoS 攻击研判（受害端）"
	ddosSourceCategory = "DDoS 攻击研判（攻击源）"
)

type transferEvidence struct {
	sample string
	file   string
	at     time.Time
	strong bool
}

type trafficEvidence struct {
	stage, outbound []transferEvidence
	tools           map[string]bool
	uploads         map[int32]string
}

func trafficTime(text string) time.Time {
	at, _ := shared.ParseFlexTimeInLocation(text, time.Local)
	return at
}

func trafficFile(arg string) string {
	if _, tail, ok := strings.Cut(arg, "=@"); ok {
		arg = tail
	}
	arg = strings.TrimLeft(arg, "@>")
	if strings.Contains(arg, "://") {
		return ""
	}
	return path.Base(strings.ToLower(strings.ReplaceAll(arg, "\\", "/")))
}

func (e *trafficEvidence) inspectCommand(text, source string, at time.Time, current bool) (staged, uploaded, flooded bool) {
	for _, hit := range shared.InspectTrafficCommands(text) {
		if hit.Flood != "" {
			e.tools[hit.Flood] = e.tools[hit.Flood] || current
			flooded = true
		}
		if hit.Stage == "" && hit.Upload == "" {
			continue
		}
		var files []string
		for _, arg := range hit.Args {
			file := trafficFile(arg)
			if file != "" {
				if staged, _ := shared.StagedDataFile("/tmp/" + file); staged {
					files = append(files, file)
				}
			}
		}
		if len(files) == 0 {
			files = []string{""}
		}
		for _, file := range files {
			if hit.Stage != "" {
				e.stage = append(e.stage, transferEvidence{source + "：" + hit.Stage, file, at, false})
				staged = true
			}
			if hit.Upload != "" {
				e.outbound = append(e.outbound, transferEvidence{source + "：" + hit.Upload, file, at, true})
				uploaded = true
			}
		}
	}
	return
}

func (e *trafficEvidence) collect(r *model.ScanResult) {
	scanAt := trafficTime(r.ScanTime)
	for _, f := range r.FileTimeline {
		if ok, sensitive := shared.StagedDataFile(f.Path); ok {
			at := trafficTime(f.ModTime)
			switch {
			case f.Timestomp && f.TrustUnix != 0:
				at = time.Unix(f.TrustUnix, 0)
			case f.ModUnix != 0:
				at = time.Unix(f.ModUnix, 0)
			}
			e.stage = append(e.stage, transferEvidence{"归集文件：" + corrSample(f.Path), trafficFile(f.Path), at, sensitive})
		}
	}
	for _, cmd := range r.CmdHistory {
		at := trafficTime(cmd.Time)
		e.inspectCommand(cmd.Command, "命令历史", at, nearDDoSSnapshot(at, scanAt))
	}
	for _, p := range r.Processes {
		at := time.Time{}
		if p.CreateTime > 0 {
			at = time.UnixMilli(p.CreateTime)
		}
		name := shared.TrafficToolName(p.Name)
		if name == "" {
			name = shared.TrafficToolName(p.Exe)
		}
		_, uploaded, _ := e.inspectCommand(p.Cmdline, fmt.Sprintf("进程 PID %d", p.PID), at, true)
		if uploaded && p.PID > 0 {
			e.uploads[p.PID] = name
		}
		if shared.IsFloodTool(name) && p.Cmdline == "" {
			e.tools[name] = true
		}
	}
	for _, event := range r.EventLogs {
		if event.Channel == "correlation" {
			continue
		}
		at := trafficTime(event.Time)
		command := event.Detail
		if event.Channel == "auditd" {
			_, command, _ = strings.Cut(command, " cmd=")
			command, _, _ = strings.Cut(command, " uid=")
		}
		current := nearDDoSSnapshot(at, scanAt)
		staged, uploaded, flooded := e.inspectCommand(command, "审计："+event.Channel, at, current)
		for _, reason := range event.RiskReasons {
			switch {
			case !staged && strings.HasPrefix(reason, shared.StageCommandPrefix):
				e.stage = append(e.stage, transferEvidence{event.Channel + "：" + reason, "", at, false})
				staged = true
			case !uploaded && strings.HasPrefix(reason, shared.UploadCommandPrefix):
				e.outbound = append(e.outbound, transferEvidence{event.Channel + "：" + reason, "", at, true})
				uploaded = true
			case !flooded && strings.HasPrefix(reason, shared.FloodCommandPrefix):
				name := strings.TrimPrefix(reason, shared.FloodCommandPrefix)
				e.tools[name] = e.tools[name] || current
			}
		}
		switch event.Category {
		case shared.CloudBulkReadCategory:
			e.outbound = append(e.outbound, transferEvidence{event.Category + "：" + corrSample(event.Detail), "", at, true})
		case shared.USBWriteCategory:
			e.outbound = append(e.outbound, transferEvidence{event.Category + "：" + corrSample(event.Detail), trafficFile(event.Detail), at, false})
		case "对象存储公开授权", "实时对象存储公开授权":
			e.outbound = append(e.outbound, transferEvidence{event.Category, "", at, false})
		default:
			for _, reason := range event.RiskReasons {
				if reason == "对象存储请求包含公开访问授权" {
					e.outbound = append(e.outbound, transferEvidence{"云审计：对象存储请求包含公开访问授权", "", at, false})
					break
				}
			}
		}
	}
	for _, artifact := range r.ExecArtifacts {
		if artifact.Source != "SRUM" {
			continue
		}
		for _, reason := range artifact.RiskReasons {
			if strings.Contains(reason, "出站流量 ≥ 100 MiB") {
				e.outbound = append(e.outbound, transferEvidence{"SRUM：" + corrSample(artifact.Detail), "", trafficTime(artifact.Time), false})
				break
			}
		}
	}
}

func publicTrafficIP(remote string) string {
	ip, err := netip.ParseAddr(remote)
	if err == nil && ip.IsGlobalUnicast() && shared.IsPublicIP(ip.Unmap().String()) {
		return ip.Unmap().String()
	}
	return ""
}

func collectTrafficCorrelations(r *model.ScanResult, add func(int, string, string, string)) {
	e := trafficEvidence{tools: make(map[string]bool), uploads: make(map[int32]string)}
	e.collect(r)
	active, fanout := e.connectionEvidence(r.Connections)
	e.exfilConclusion(active, add)
	e.ddosConclusions(r, fanout, add)
}

func (e trafficEvidence) connectionEvidence(conns []model.Connection) (active, fanout string) {
	type endpoint struct {
		ip   string
		pid  int32
		port uint32
	}
	peers := make(map[endpoint]map[uint32]bool)
	listeners := make(map[uint32]bool)
	for _, c := range conns {
		if strings.EqualFold(c.Status, "LISTEN") {
			listeners[c.LocalPort] = true
		}
	}
	for _, c := range conns {
		ip := publicTrafficIP(c.RemoteAddr)
		if ip == "" || c.RemotePort == 0 || c.RemotePort > 65535 {
			continue
		}
		switch strings.ToUpper(c.Status) {
		case "ESTABLISHED":
			if tool, ok := e.uploads[c.PID]; ok && active == "" {
				if tool == "" {
					tool = c.ProcessName
				}
				active = fmt.Sprintf("PID %d (%s) 与 %s 建立公网连接", c.PID, corrSample(tool), ip)
			}
		case "SYN_SENT":
		default:
			continue
		}
		if c.PID <= 0 || c.LocalPort < 1024 || listeners[c.LocalPort] {
			continue
		}
		key := endpoint{ip, c.PID, c.RemotePort}
		ports := peers[key]
		if ports == nil {
			ports = make(map[uint32]bool)
			peers[key] = ports
		}
		ports[c.LocalPort] = true
	}
	maxPorts := 0
	for key, ports := range peers {
		if len(ports) >= 256 {
			sample := fmt.Sprintf("PID %d 对 %s 建立或尝试 %d 条连接（不同本地端口）", key.pid,
				netip.AddrPortFrom(netip.MustParseAddr(key.ip), uint16(key.port)), len(ports))
			if len(ports) > maxPorts || len(ports) == maxPorts && sample < fanout {
				fanout = sample
				maxPorts = len(ports)
			}
		}
	}
	return
}

func (e trafficEvidence) exfilConclusion(active string, add func(int, string, string, string)) {
	if active != "" {
		add(90, exfilCategory, active, "外部上传命令与同一 PID 的公网连接并存；尚不能证实文件内容或传输完成")
		return
	}
	var standalone string
	for _, transfer := range e.outbound {
		for _, stage := range e.stage {
			if stage.file != "" && transfer.file != "" && stage.file != transfer.file {
				continue
			}
			matchedFile := stage.file != "" && stage.file == transfer.file
			knownTimes := !stage.at.IsZero() && !transfer.at.IsZero()
			nearby := knownTimes && !transfer.at.Before(stage.at) && transfer.at.Sub(stage.at) <= time.Hour
			if nearby || matchedFile && !knownTimes {
				add(85, exfilCategory, stage.sample+"；"+transfer.sample, "归集和后续外部传输线索相互印证；需要核实实际外传文件和范围")
				return
			}
		}
		if transfer.strong && standalone == "" {
			standalone = transfer.sample
		}
	}
	if standalone == "" {
		for _, stage := range e.stage {
			if stage.strong {
				standalone = stage.sample
				break
			}
		}
	}
	if standalone != "" {
		add(50, exfilCategory, standalone, "单一归集或外部传输迹象，尚不能确认外泄")
	}
}

func nearDDoSSnapshot(at, scanAt time.Time) bool {
	return !at.IsZero() && !scanAt.IsZero() && at.Sub(scanAt).Abs() <= 5*time.Minute
}

func (e trafficEvidence) ddosConclusions(r *model.ScanResult, fanout string, add func(int, string, string, string)) {
	type signal struct {
		sample          string
		severe, current bool
	}
	victim, source := make(map[string]signal), make(map[string]signal)
	better := func(a, b signal) bool {
		if b.sample == "" || a.severe != b.severe {
			return b.sample == "" || a.severe
		}
		if a.current != b.current {
			return a.current
		}
		return a.sample < b.sample
	}
	store := func(dst map[string]signal, key string, s signal) {
		if better(s, dst[key]) {
			dst[key] = s
		}
	}
	for _, item := range r.NetRecon {
		if item.Kind != "DDoS" || item.RiskLevel != model.RiskHigh && item.RiskLevel != model.RiskMedium {
			continue
		}
		s := signal{item.Value + "：" + item.Detail, item.RiskLevel == model.RiskHigh, true}
		switch item.Value {
		case "SYN_RECV", "RX pressure":
			store(victim, item.Value, s)
		case "SYN_SENT", "raw socket":
			store(source, item.Value, s)
		}
	}
	scanAt := trafficTime(r.ScanTime)
	var recentWeb signal
	for _, item := range r.WebLogs {
		if item.RiskLevel != model.RiskHigh && item.RiskLevel != model.RiskMedium {
			continue
		}
		if reason := shared.WebFloodReason(item.RiskReasons); reason != "" {
			s := signal{corrSample(reason), item.RiskLevel == model.RiskHigh, nearDDoSSnapshot(trafficTime(item.SampleTime), scanAt)}
			store(victim, "L7", s)
			if s.current && better(s, recentWeb) {
				recentWeb = s
			}
		}
	}
	if fanout != "" && source["SYN_SENT"].sample == "" {
		source["连接集中"] = signal{sample: fanout, current: true}
	}
	if len(e.tools) != 0 {
		names := make([]string, 0, len(e.tools))
		for name, current := range e.tools {
			if current {
				names = append(names, name)
			}
		}
		current := len(names) > 0
		if !current {
			for name := range e.tools {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		source["洪泛工具"] = signal{sample: "洪泛或负载测试工具：" + strings.Join(names, ", "), current: current}
	}
	emit := func(cat, reason string, signals map[string]signal) {
		if len(signals) == 0 {
			return
		}
		var best signal
		var details []string
		for kind, s := range signals {
			if better(s, best) {
				best = s
			}
			if kind == "L7" && recentWeb.sample != "" {
				s = recentWeb
			}
			if s.current {
				details = append(details, s.sample)
			}
		}
		switch {
		case len(details) >= 2 && (!best.severe || best.current):
			sort.Strings(details)
			add(85, cat, strings.Join(details, "；"), reason)
		case best.severe:
			add(85, cat, best.sample, reason)
		default:
			add(50, cat, best.sample, reason)
		}
	}
	emit(ddosVictimCategory, "入站拥塞/连接或应用层请求洪泛迹象；也需排除正常突发和服务故障", victim)
	emit(ddosSourceCategory, "出站连接、原始套接字或洪泛工具迹象；需排除授权压测与网络故障", source)
}
