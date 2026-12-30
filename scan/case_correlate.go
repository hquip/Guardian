package scan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardian/buildinfo"
	"guardian/collector/shared"
	"guardian/model"
)

const (
	defaultCaseWindow       = 24 * time.Hour
	defaultCaseMaxTimeline  = 2000
	maxScanFileBytes        = 256 << 20 // 256 MiB 防误传大文件导致 OOM
	clockSkewAlertThreshold = 5 * time.Minute
	maxLateralChains        = 50
)

// LoadedScan 表示从磁盘成功加载的一份主机扫描结果及其来源文件路径。
type LoadedScan struct {
	SourceFile string
	Result     model.ScanResult
}

// CaseOptions 控制多主机关联的时间窗与时间线输出规模。
type CaseOptions struct {
	// Window 为跨主机关联时间窗；<=0 表示不限制时间窗。
	Window time.Duration
	// MaxTimelineEvents 为案件时间线最大保留条数；<=0 时使用默认上限 2000。
	MaxTimelineEvents int
}

// LoadScanFiles 从一组文件或目录路径加载已保存的 Guardian ScanResult JSON。
// 任何无法读取、JSON 非法或非 Guardian 扫描结果的文件都会记录到 issues，绝不静默跳过。
func LoadScanFiles(paths []string) ([]LoadedScan, []model.CaseLoadIssue) {
	var fileList []string
	var issues []model.CaseLoadIssue
	seen := make(map[string]bool)

	addFile := func(p string) {
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = filepath.Clean(p)
		}
		if seen[abs] {
			return
		}
		seen[abs] = true
		fileList = append(fileList, p)
	}

	for _, raw := range paths {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			issues = append(issues, model.CaseLoadIssue{Path: p, Reason: "无法访问文件或目录：" + err.Error()})
			continue
		}
		if info.IsDir() {
			entries, err := os.ReadDir(p)
			if err != nil {
				issues = append(issues, model.CaseLoadIssue{Path: p, Reason: "无法读取目录：" + err.Error()})
				continue
			}
			found := 0
			for _, ent := range entries {
				if ent.IsDir() {
					continue
				}
				if strings.EqualFold(filepath.Ext(ent.Name()), ".json") {
					addFile(filepath.Join(p, ent.Name()))
					found++
				}
			}
			if found == 0 {
				issues = append(issues, model.CaseLoadIssue{Path: p, Reason: "目录中未发现 .json 扫描结果文件"})
			}
			continue
		}
		addFile(p)
	}

	var scans []LoadedScan
	for _, p := range fileList {
		info, err := os.Stat(p)
		if err != nil {
			issues = append(issues, model.CaseLoadIssue{Path: p, Reason: "无法读取文件信息：" + err.Error()})
			continue
		}
		if info.Size() > maxScanFileBytes {
			issues = append(issues, model.CaseLoadIssue{Path: p, Reason: fmt.Sprintf("文件超过上限（%d 字节 > %d 字节）", info.Size(), maxScanFileBytes)})
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			issues = append(issues, model.CaseLoadIssue{Path: p, Reason: "读取失败：" + err.Error()})
			continue
		}
		data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
		var res model.ScanResult
		if err := json.Unmarshal(data, &res); err != nil {
			issues = append(issues, model.CaseLoadIssue{Path: p, Reason: "JSON 解析失败：" + err.Error()})
			continue
		}
		if !looksLikeScanResult(&res) {
			issues = append(issues, model.CaseLoadIssue{Path: p, Reason: "文件内容不是有效的 Guardian ScanResult（缺少 host/scanTime/coverage 等核心字段）"})
			continue
		}
		scans = append(scans, LoadedScan{SourceFile: p, Result: res})
	}
	return scans, issues
}

func looksLikeScanResult(r *model.ScanResult) bool {
	if r == nil {
		return false
	}
	return r.Host.Hostname != "" ||
		r.Host.OS != "" ||
		r.ScanTime != "" ||
		r.ToolVersion != "" ||
		len(r.Coverage) > 0 ||
		len(r.Processes) > 0 ||
		len(r.Connections) > 0 ||
		len(r.EventLogs) > 0 ||
		len(r.FileTimeline) > 0 ||
		len(r.WebLogs) > 0 ||
		len(r.Timeline) > 0 ||
		len(r.Persistence) > 0 ||
		len(r.Accounts) > 0 ||
		len(r.CmdHistory) > 0 ||
		len(r.RuleHits) > 0 ||
		len(r.MemShell) > 0 ||
		len(r.Sources) > 0
}

type hostContext struct {
	idx         int
	host        model.CaseHost
	res         model.ScanResult
	loc         *time.Location
	localIPs    map[string]bool
	listenPorts map[uint32]bool
	procRisk    map[int32]bool
	hasRisk     bool
}

type edgeKey struct {
	fromID string
	toID   string
}

type edgeAccum struct {
	edge          model.LateralEdge
	techniques    map[string]bool
	evSeen        map[string]bool
	hasOutbound   bool
	hasInbound    bool
	outboundUnix  int64
	inboundUnix   int64
	outboundTimes []int64
	inboundTimes  []int64
	hostSourceHit bool
}

type peerAccum struct {
	ip         string
	ports      map[uint32]bool
	protocols  map[string]bool
	hostIDs    map[string]string // hostID -> hostname
	hasOut     bool
	hasIn      bool
	risk       model.RiskLevel
	reasons    []string
	reasonSeen map[string]bool
}

type indicatorAccum struct {
	kind      string
	kindLabel string
	value     string
	hosts     map[string]string // hostID -> hostname
	risk      model.RiskLevel
	count     int
	firstUnix int64
	firstTime string
	lastUnix  int64
	lastTime  string
	evidence  []model.CaseEvidence
	evSeen    map[string]bool
}

// CorrelateCase 将多份主机扫描结果关联为案件级统一时间线、横向移动路径与共享指标。
func CorrelateCase(scans []LoadedScan, loadIssues []model.CaseLoadIssue, opt CaseOptions) model.CaseCorrelation {
	maxTL := opt.MaxTimelineEvents
	if maxTL <= 0 {
		maxTL = defaultCaseMaxTimeline
	}
	windowHours := int(opt.Window / time.Hour)
	if opt.Window < 0 {
		windowHours = 0
	}

	out := model.CaseCorrelation{
		GeneratedAt:      time.Now().Format("2006-01-02 15:04:05"),
		ToolVersion:      buildinfo.Version,
		WindowHours:      windowHours,
		Hosts:            []model.CaseHost{},
		LoadIssues:       append([]model.CaseLoadIssue(nil), loadIssues...),
		LateralEdges:     []model.LateralEdge{},
		LateralChains:    []model.LateralChain{},
		SharedIndicators: []model.SharedIndicator{},
		UnscannedPeers:   []model.UnscannedPeer{},
		Timeline:         []model.CaseTimelineEvent{},
		Gaps:             []model.CaseGap{},
	}

	for _, iss := range loadIssues {
		out.Gaps = append(out.Gaps, model.CaseGap{
			Scope:  "input",
			Reason: fmt.Sprintf("输入文件 %s 加载失败：%s", iss.Path, iss.Reason),
			Impact: "该主机数据未纳入本次案件关联，可能遗漏横向跳板或入口证据。",
		})
	}

	if len(scans) == 0 {
		out.Summary.LoadErrorCount = len(loadIssues)
		out.Summary.GapCount = len(out.Gaps)
		out.Summary.Narrative = "未加载到有效的扫描结果文件，无法开展多主机关联。"
		return out
	}

	// 按主机名、扫描时间、来源文件稳定排序，保证 H1..Hn 编号确定。
	ordered := append([]LoadedScan(nil), scans...)
	sort.SliceStable(ordered, func(i, j int) bool {
		hi := strings.ToLower(strings.TrimSpace(ordered[i].Result.Host.Hostname))
		hj := strings.ToLower(strings.TrimSpace(ordered[j].Result.Host.Hostname))
		if hi != hj {
			return hi < hj
		}
		if ordered[i].Result.ScanTime != ordered[j].Result.ScanTime {
			return ordered[i].Result.ScanTime < ordered[j].Result.ScanTime
		}
		return ordered[i].SourceFile < ordered[j].SourceFile
	})

	// 1. 主机画像、本机 IP 提取与覆盖盲区评估。
	ctxs := make([]*hostContext, 0, len(ordered))
	ipToHosts := make(map[string][]int)
	hostnameCount := make(map[string][]string)

	for i, sc := range ordered {
		id := fmt.Sprintf("H%d", i+1)
		hostname := strings.TrimSpace(sc.Result.Host.Hostname)
		if hostname == "" {
			hostname = strings.TrimSuffix(filepath.Base(sc.SourceFile), filepath.Ext(sc.SourceFile))
			if hostname == "" {
				hostname = id
			}
			out.Gaps = append(out.Gaps, model.CaseGap{
				Scope:    "host_coverage",
				HostID:   id,
				Hostname: hostname,
				Reason:   fmt.Sprintf("文件 %s 缺少 host.hostname，已用文件名 %q 代替", sc.SourceFile, hostname),
				Impact:   "基于主机名的命令行横向匹配可能受影响。",
			})
		}

		localIPSet := extractHostLocalIPs(&sc.Result)
		localIPs := sortedKeys(localIPSet)
		for _, ip := range localIPs {
			ipToHosts[ip] = append(ipToHosts[ip], i)
		}

		procRisk := make(map[int32]bool)
		for _, p := range sc.Result.Processes {
			if isCaseRisk(p.RiskLevel) {
				procRisk[p.PID] = true
			}
		}

		high, med, low := countHostRisks(&sc.Result)
		cov := summarizeHostCoverage(&sc.Result)
		ch := model.CaseHost{
			ID:            id,
			Hostname:      hostname,
			SourceFile:    sc.SourceFile,
			OS:            sc.Result.Host.OS,
			Platform:      sc.Result.Host.Platform,
			PlatformVer:   sc.Result.Host.PlatformVer,
			KernelArch:    sc.Result.Host.KernelArch,
			ScanTime:      sc.Result.ScanTime,
			ToolVersion:   sc.Result.ToolVersion,
			LocalIPs:      localIPs,
			HighCount:     high,
			MediumCount:   med,
			LowCount:      low,
			TimelineCount: len(sc.Result.Timeline),
			Role:          model.CaseRoleIsolated,
			RoleLabel:     caseRoleLabel(model.CaseRoleIsolated),
			Coverage:      cov,
		}

		listenPorts := make(map[uint32]bool)
		for _, c := range sc.Result.Connections {
			if strings.EqualFold(strings.TrimSpace(c.Status), "LISTEN") && c.LocalPort > 0 {
				listenPorts[c.LocalPort] = true
			}
		}
		for _, nr := range sc.Result.NetRecon {
			if !strings.EqualFold(nr.Kind, "Listen") {
				continue
			}
			if _, portStr, err := net.SplitHostPort(strings.TrimSpace(nr.Value)); err == nil {
				if p, err := strconv.ParseUint(portStr, 10, 32); err == nil && p > 0 {
					listenPorts[uint32(p)] = true
				}
			}
		}

		ctx := &hostContext{
			idx:         i,
			host:        ch,
			res:         sc.Result,
			loc:         inferHostLocation(&sc.Result),
			localIPs:    localIPSet,
			listenPorts: listenPorts,
			procRisk:    procRisk,
			hasRisk:     high > 0 || med > 0,
		}
		ctxs = append(ctxs, ctx)
		hostnameCount[strings.ToLower(hostname)] = append(hostnameCount[strings.ToLower(hostname)], id)

		// 上报单机覆盖盲区：缺日志/跳过维度/超时/容器受限绝不冒充「无横向」。
		var blindReasons []string
		if len(cov.SkippedDims) > 0 {
			blindReasons = append(blindReasons, "跳过维度："+strings.Join(cov.SkippedDims, "、"))
		}
		if cov.TimeoutCount > 0 {
			blindReasons = append(blindReasons, fmt.Sprintf("%d 项采集超时中止", cov.TimeoutCount))
		}
		if cov.IncompleteSources > 0 {
			blindReasons = append(blindReasons, fmt.Sprintf("%d 个采集源未完整读取", cov.IncompleteSources))
		}
		if cov.RuntimeWarning != "" {
			blindReasons = append(blindReasons, cov.RuntimeWarning)
		}
		if len(blindReasons) > 0 {
			out.Gaps = append(out.Gaps, model.CaseGap{
				Scope:    "host_coverage",
				HostID:   id,
				Hostname: hostname,
				Reason:   strings.Join(blindReasons, "；"),
				Impact:   "该主机存在采集盲区，未见出站/入站横向边不代表未发生横向移动。",
			})
		}
	}

	// 检测重复主机名快照。
	for _, ids := range hostnameCount {
		if len(ids) > 1 {
			sort.Strings(ids)
			out.Gaps = append(out.Gaps, model.CaseGap{
				Scope:  "duplicate_host",
				Reason: fmt.Sprintf("检测到同一主机名对应多份扫描快照（%s）", strings.Join(ids, "、")),
				Impact: "已按独立节点保留，审阅时间线与横向边时请注意区分同一主机的不同采样时刻。",
			})
		}
	}

	// 构建无歧义 IP -> hostIndex 映射；冲突 IP 记录盲区，避免错误归因。
	unambiguousIP := make(map[string]int)
	for _, ip := range sortedMapKeys(ipToHosts) {
		idxs := ipToHosts[ip]
		if len(idxs) == 1 {
			unambiguousIP[ip] = idxs[0]
			continue
		}
		var names []string
		for _, idx := range idxs {
			names = append(names, fmt.Sprintf("%s(%s)", ctxs[idx].host.ID, ctxs[idx].host.Hostname))
		}
		out.Gaps = append(out.Gaps, model.CaseGap{
			Scope:  "ip_ambiguity",
			Reason: fmt.Sprintf("IP %s 同时出现在多台主机的本机地址中（%s），可能为容器网桥/NAT/VIP", ip, strings.Join(names, "、")),
			Impact: "已跳过仅凭该 IP 的自动跨主机归因，防止误连横向边。",
		})
	}

	// 2. 跨主机横向移动边、外部入口边、未扫描内网对端发现。
	edges := make(map[edgeKey]*edgeAccum)
	peers := make(map[string]*peerAccum)

	getEdge := func(fromID, fromLabel string, fromExt bool, toCtx *hostContext) *edgeAccum {
		k := edgeKey{fromID: fromID, toID: toCtx.host.ID}
		if acc, ok := edges[k]; ok {
			return acc
		}
		acc := &edgeAccum{
			edge: model.LateralEdge{
				FromID:       fromID,
				FromLabel:    fromLabel,
				FromExternal: fromExt,
				ToID:         toCtx.host.ID,
				ToLabel:      toCtx.host.Hostname,
				Confidence:   model.PathInferred,
				RiskLevel:    model.RiskLow,
			},
			techniques: make(map[string]bool),
			evSeen:     make(map[string]bool),
		}
		edges[k] = acc
		return acc
	}

	addEdgeEvidence := func(acc *edgeAccum, tech string, risk model.RiskLevel, account, srcIP, dstIP string, port uint32, unix int64, tstr string, ev model.CaseEvidence, isOutbound, isInbound bool) {
		if tech != "" {
			acc.techniques[tech] = true
		}
		if riskRank(risk) > riskRank(acc.edge.RiskLevel) {
			acc.edge.RiskLevel = risk
		}
		if acc.edge.Account == "" && account != "" {
			acc.edge.Account = account
		}
		if acc.edge.SourceIP == "" && srcIP != "" {
			acc.edge.SourceIP = srcIP
		}
		if acc.edge.TargetIP == "" && dstIP != "" {
			acc.edge.TargetIP = dstIP
		}
		if acc.edge.Port == 0 && port > 0 {
			acc.edge.Port = port
		}
		if unix > 0 {
			if acc.edge.FirstUnix == 0 || unix < acc.edge.FirstUnix {
				acc.edge.FirstUnix = unix
				acc.edge.FirstTime = tstr
			}
			if unix > acc.edge.LastUnix {
				acc.edge.LastUnix = unix
				acc.edge.LastTime = tstr
			}
			if isOutbound {
				acc.outboundTimes = append(acc.outboundTimes, unix)
				if acc.outboundUnix == 0 || unix < acc.outboundUnix {
					acc.outboundUnix = unix
				}
			}
			if isInbound {
				acc.inboundTimes = append(acc.inboundTimes, unix)
				if acc.inboundUnix == 0 || unix < acc.inboundUnix {
					acc.inboundUnix = unix
				}
			}
		}
		if isOutbound {
			acc.hasOutbound = true
		}
		if isInbound {
			acc.hasInbound = true
		}
		sig := ev.HostID + "|" + ev.Source + "|" + ev.Detail + "|" + ev.Time
		if !acc.evSeen[sig] {
			acc.evSeen[sig] = true
			acc.edge.Evidence = append(acc.edge.Evidence, ev)
		}
	}

	recordUnscannedPeer := func(ip string, port uint32, proto string, fromCtx *hostContext, outbound bool, risk model.RiskLevel, reason string) {
		addr, ok := parseValidNonLoopbackIP(ip)
		if !ok || !isInternalIP(addr) {
			return
		}
		ipStr := addr.String()
		if _, known := ipToHosts[ipStr]; known {
			return
		}
		p, ok := peers[ipStr]
		if !ok {
			p = &peerAccum{
				ip:         ipStr,
				ports:      make(map[uint32]bool),
				protocols:  make(map[string]bool),
				hostIDs:    make(map[string]string),
				risk:       risk,
				reasonSeen: make(map[string]bool),
			}
			peers[ipStr] = p
		}
		if port > 0 {
			p.ports[port] = true
		}
		if proto != "" {
			p.protocols[proto] = true
		}
		p.hostIDs[fromCtx.host.ID] = fromCtx.host.Hostname
		if outbound {
			p.hasOut = true
		} else {
			p.hasIn = true
		}
		if riskRank(risk) > riskRank(p.risk) {
			p.risk = risk
		}
		if reason != "" && !p.reasonSeen[reason] {
			p.reasonSeen[reason] = true
			p.reasons = append(p.reasons, reason)
		}
	}

	// 2a. 活动网络连接（Host A -> Host B 或未扫描内网对端）。
	for _, src := range ctxs {
		for _, c := range src.res.Connections {
			if strings.EqualFold(c.Status, "LISTEN") || strings.EqualFold(c.Status, "NONE") {
				continue
			}
			remoteAddr, ok := parseValidNonLoopbackIP(c.RemoteAddr)
			if !ok {
				continue
			}
			remoteIP := remoteAddr.String()
			connRisky := isCaseRisk(c.RiskLevel) || src.procRisk[c.PID]
			accepted := isAcceptedServerConn(src, c)
			svcPort := c.RemotePort
			if accepted {
				svcPort = c.LocalPort
			}
			tech, isLatPort := lateralPortTech(svcPort)

			if peerIdx, ok := unambiguousIP[remoteIP]; ok && peerIdx != src.idx {
				peer := ctxs[peerIdx]
				// 避免两台完全干净主机之间的常规业务连接误报。
				if !connRisky && !(isLatPort && (src.hasRisk || peer.hasRisk)) {
					continue
				}
				if tech == "" {
					tech = "网络连接"
				}
				edgeRisk := c.RiskLevel
				if !isCaseRisk(edgeRisk) {
					edgeRisk = model.RiskMedium
				}
				if accepted {
					// 本机为服务端监听端口（如 sshd/smb/rdp），说明是对端发起连接进入本机，避免方向反转。
					acc := getEdge(peer.host.ID, peer.host.Hostname, false, src)
					acc.hostSourceHit = true
					detail := fmt.Sprintf("服务端接受连接 %s:%d → %s:%d (%s, 进程=%s PID=%d)", remoteIP, c.RemotePort, c.LocalAddr, c.LocalPort, c.Status, c.ProcessName, c.PID)
					if len(c.RiskReasons) > 0 {
						detail += "；" + strings.Join(c.RiskReasons, "；")
					}
					addEdgeEvidence(acc, tech, edgeRisk, "", remoteIP, c.LocalAddr, c.LocalPort, 0, "",
						model.CaseEvidence{HostID: src.host.ID, Hostname: src.host.Hostname, Source: model.DimNetwork, Detail: detail},
						false, true)
				} else {
					acc := getEdge(src.host.ID, src.host.Hostname, false, peer)
					acc.hostSourceHit = true
					detail := fmt.Sprintf("%s:%d → %s:%d (%s, 进程=%s PID=%d)", c.LocalAddr, c.LocalPort, remoteIP, c.RemotePort, c.Status, c.ProcessName, c.PID)
					if len(c.RiskReasons) > 0 {
						detail += "；" + strings.Join(c.RiskReasons, "；")
					}
					addEdgeEvidence(acc, tech, edgeRisk, "", c.LocalAddr, remoteIP, c.RemotePort, 0, "",
						model.CaseEvidence{HostID: src.host.ID, Hostname: src.host.Hostname, Source: model.DimNetwork, Detail: detail},
						true, false)
				}
				continue
			}

			// 未纳入扫描的内网对端：仅记录高危/可疑连接，或已失陷主机对横向端口的交互。
			if connRisky || (isLatPort && src.hasRisk) {
				if tech == "" {
					tech = "网络连接"
				}
				peerRisk := c.RiskLevel
				if !isCaseRisk(peerRisk) {
					peerRisk = model.RiskMedium
				}
				if accepted {
					reason := fmt.Sprintf("未扫描内网主机 %s 通过 %s(%d) 连接至 %s(%s)（进程=%s）", remoteIP, tech, c.LocalPort, src.host.ID, src.host.Hostname, c.ProcessName)
					recordUnscannedPeer(remoteIP, c.LocalPort, tech, src, false, peerRisk, reason)
				} else {
					reason := fmt.Sprintf("%s(%s) 通过 %s(%d) 出站连接至未扫描内网主机 %s（进程=%s）", src.host.ID, src.host.Hostname, tech, c.RemotePort, remoteIP, c.ProcessName)
					recordUnscannedPeer(remoteIP, c.RemotePort, tech, src, true, peerRisk, reason)
				}
			}
		}
	}

	// 2b. 入站事件日志与 Web 访问日志（Host A -> Host B 或 EXT -> Host B）。
	for _, dst := range ctxs {
		for _, e := range dst.res.EventLogs {
			if e.Channel == "correlation" || isOutboundOnlyEvent(e) || isCloudAuditEvent(e) {
				continue
			}
			account, srcIP := extractEventSource(e)
			if !srcIP.IsValid() {
				continue
			}
			srcIPStr := srcIP.String()
			evRisky := isCaseRisk(e.RiskLevel)
			isLatEvt := isLateralEvent(e)
			if !evRisky && !isLatEvt {
				continue
			}
			unix, tstr := parseEventUnixInLoc(e.Time, dst.loc)
			tech := inferEventTechnique(e)

			if srcIdx, ok := unambiguousIP[srcIPStr]; ok && srcIdx != dst.idx {
				src := ctxs[srcIdx]
				// 两台主机均干净且事件本身无风险时不报横向。
				if !evRisky && !src.hasRisk && !dst.hasRisk {
					continue
				}
				edgeRisk := e.RiskLevel
				if !isCaseRisk(edgeRisk) {
					edgeRisk = model.RiskMedium
				}
				acc := getEdge(src.host.ID, src.host.Hostname, false, dst)
				acc.hostSourceHit = true
				detail := fmt.Sprintf("[%s EventID=%d] %s：%s", e.Channel, e.EventID, e.Category, e.Detail)
				addEdgeEvidence(acc, tech, edgeRisk, account, srcIPStr, firstIP(dst.host.LocalIPs), 0, unix, tstr,
					model.CaseEvidence{HostID: dst.host.ID, Hostname: dst.host.Hostname, Source: model.DimLogAudit, Detail: detail, Time: tstr},
					false, true)
				continue
			}

			// 外部攻击源或未扫描内网源。
			if evRisky {
				if isInternalIP(srcIP) {
					reason := fmt.Sprintf("未扫描内网主机 %s 向 %s(%s) 发起 %s（%s）", srcIPStr, dst.host.ID, dst.host.Hostname, tech, e.Category)
					recordUnscannedPeer(srcIPStr, 0, tech, dst, false, e.RiskLevel, reason)
				}
				// 仅在真正有风险的入站事件（如爆破成功/高危远程登录/横向执行）时创建 EXT 入口边。
				if e.RiskLevel == model.RiskHigh || (evRisky && isExternalEntryEvent(e)) {
					extID := "EXT:" + srcIPStr
					acc := getEdge(extID, srcIPStr, true, dst)
					detail := fmt.Sprintf("[%s EventID=%d] %s：%s", e.Channel, e.EventID, e.Category, e.Detail)
					addEdgeEvidence(acc, tech, e.RiskLevel, account, srcIPStr, firstIP(dst.host.LocalIPs), 0, unix, tstr,
						model.CaseEvidence{HostID: dst.host.ID, Hostname: dst.host.Hostname, Source: model.DimLogAudit, Detail: detail, Time: tstr},
						false, true)
				}
			}
		}

		for _, w := range dst.res.WebLogs {
			if !isCaseRisk(w.RiskLevel) {
				continue
			}
			srcIP, ok := parseValidNonLoopbackIP(w.ClientIP)
			if !ok {
				continue
			}
			srcIPStr := srcIP.String()
			unix, tstr := parseEventUnixInLoc(firstNonEmptyStr(w.SampleTime, w.LastTime), webLogLocation(w, dst.loc))
			detail := fmt.Sprintf("Web攻击源 %s（请求=%d 4xx=%d 样本=%s）", srcIPStr, w.Hits, w.Bad4xx, w.SamplePath)
			if len(w.RiskReasons) > 0 {
				detail += "；" + strings.Join(w.RiskReasons, "；")
			}

			if srcIdx, ok := unambiguousIP[srcIPStr]; ok && srcIdx != dst.idx {
				src := ctxs[srcIdx]
				acc := getEdge(src.host.ID, src.host.Hostname, false, dst)
				acc.hostSourceHit = true
				addEdgeEvidence(acc, "Web攻击", w.RiskLevel, "", srcIPStr, firstIP(dst.host.LocalIPs), 0, unix, tstr,
					model.CaseEvidence{HostID: dst.host.ID, Hostname: dst.host.Hostname, Source: model.DimWebLog, Detail: detail, Time: tstr},
					false, true)
			} else {
				if isInternalIP(srcIP) {
					recordUnscannedPeer(srcIPStr, 0, "Web攻击", dst, false, w.RiskLevel,
						fmt.Sprintf("未扫描内网主机 %s 对 %s(%s) 发起 Web 攻击（%s）", srcIPStr, dst.host.ID, dst.host.Hostname, w.SamplePath))
				}
				extID := "EXT:" + srcIPStr
				acc := getEdge(extID, srcIPStr, true, dst)
				addEdgeEvidence(acc, "Web攻击", w.RiskLevel, "", srcIPStr, firstIP(dst.host.LocalIPs), 0, unix, tstr,
					model.CaseEvidence{HostID: dst.host.ID, Hostname: dst.host.Hostname, Source: model.DimWebLog, Detail: detail, Time: tstr},
					false, true)
			}
		}
	}

	// 2c. 出站命令历史 / 进程命令行 / 持久化 / 4648 显式凭据中对其他主机的引用。
	for _, src := range ctxs {
		type cmdRef struct {
			source  string
			text    string
			account string
			risk    model.RiskLevel
			unix    int64
			tstr    string
		}
		var refs []cmdRef
		for _, c := range src.res.CmdHistory {
			if !isCaseRisk(c.RiskLevel) {
				continue
			}
			unix, tstr := parseEventUnixInLoc(c.Time, src.loc)
			refs = append(refs, cmdRef{source: model.DimCmdHistory, text: c.Command, account: c.User, risk: c.RiskLevel, unix: unix, tstr: tstr})
		}
		for _, p := range src.res.Processes {
			if !isCaseRisk(p.RiskLevel) || strings.TrimSpace(p.Cmdline) == "" {
				continue
			}
			var unix int64
			var tstr string
			if p.CreateTime > 0 {
				t := time.UnixMilli(p.CreateTime).UTC()
				unix = t.Unix()
				tstr = t.Format("2006-01-02 15:04:05")
			}
			refs = append(refs, cmdRef{source: model.DimProcess, text: p.Cmdline, account: p.Username, risk: p.RiskLevel, unix: unix, tstr: tstr})
		}
		for _, p := range src.res.Persistence {
			if !isCaseRisk(p.RiskLevel) || strings.TrimSpace(p.Command) == "" {
				continue
			}
			var unix int64
			var tstr string
			if p.ModUnix > 0 {
				unix = p.ModUnix
				tstr = time.Unix(p.ModUnix, 0).UTC().Format("2006-01-02 15:04:05")
			}
			refs = append(refs, cmdRef{source: model.DimPersistence, text: p.Command, account: p.User, risk: p.RiskLevel, unix: unix, tstr: tstr})
		}
		for _, e := range src.res.EventLogs {
			// 仅 4648（显式凭据出站登录）与 WinRM Operational Event 6 属于源端出站事件；4624/4625/5140/7045/91/169 等在 2b/2d 处理。
			isWinRMOut := isWinRMChannel(e.Channel) && e.EventID == 6
			isExplicitCred := e.EventID == 4648 || strings.Contains(e.Category, "显式凭据")
			if !isExplicitCred && !isWinRMOut {
				continue
			}
			if !isCaseRisk(e.RiskLevel) && !isWinRMOut {
				continue
			}
			unix, tstr := parseEventUnixInLoc(e.Time, src.loc)
			acct, _ := extractEventSource(e)
			risk := e.RiskLevel
			if isWinRMOut && !isCaseRisk(risk) {
				risk = model.RiskMedium
			}
			refs = append(refs, cmdRef{source: model.DimLogAudit, text: e.Detail, account: acct, risk: risk, unix: unix, tstr: tstr})
		}

		for _, ref := range refs {
			tech := inferCommandTechnique(ref.text)
			matchedAnyHost := false
			for _, dst := range ctxs {
				if dst.idx == src.idx {
					continue
				}
				if !src.hasRisk && !dst.hasRisk && tech == "WinRM" {
					continue
				}
				matchedTarget := matchHostTarget(ref.text, dst, unambiguousIP)
				if matchedTarget == "" {
					continue
				}
				matchedAnyHost = true
				acc := getEdge(src.host.ID, src.host.Hostname, false, dst)
				detail := fmt.Sprintf("命中目标 %s：%s", matchedTarget, truncateText(ref.text, 220))
				addEdgeEvidence(acc, tech, ref.risk, ref.account, firstIP(src.host.LocalIPs), matchedTarget, 0, ref.unix, ref.tstr,
					model.CaseEvidence{HostID: src.host.ID, Hostname: src.host.Hostname, Source: ref.source, Detail: detail, Time: ref.tstr},
					true, false)
			}
			// 若命令中出现未扫描的内网 IP，也记入未扫描对端清单。
			for _, ipStr := range extractIPsFromText(ref.text) {
				if src.localIPs[ipStr] {
					continue
				}
				if _, known := ipToHosts[ipStr]; known {
					continue
				}
				if !matchedAnyHost || isLateralCommand(ref.text) {
					recordUnscannedPeer(ipStr, 0, tech, src, true, ref.risk,
						fmt.Sprintf("%s(%s) 的 %s 中引用了未扫描内网主机 %s", src.host.ID, src.host.Hostname, ref.source, ipStr))
				}
			}
		}
	}

	// 2d. 无源 IP 的目标端横向执行事件关联（Windows 7045/4697 远程服务创建 & WinRM 91/169 入站会话）。
	corrWin := opt.Window
	if corrWin <= 0 || corrWin > 30*time.Minute {
		corrWin = 30 * time.Minute
	}
	for _, dst := range ctxs {
		for _, e := range dst.res.EventLogs {
			if e.Channel == "correlation" {
				continue
			}
			isSvcExec := (e.EventID == 7045 || e.EventID == 4697) && isSuspiciousRemoteServiceEvent(e)
			isWinRMIn := isWinRMChannel(e.Channel) && (e.EventID == 91 || e.EventID == 169)
			if !isSvcExec && !isWinRMIn {
				continue
			}
			acct, srcIP := extractEventSource(e)
			if srcIP.IsValid() {
				continue // 已在 2b 按源 IP 精确归因
			}
			unix, tstr := parseEventUnixInLoc(e.Time, dst.loc)
			if unix <= 0 {
				continue
			}
			var best *edgeAccum
			bestDelta := int64(1<<62 - 1)
			for _, acc := range edges {
				if acc.edge.ToID != dst.host.ID || acc.edge.FromExternal {
					continue
				}
				if isSvcExec && (!acc.hasInbound || !edgeHasAnyTech(acc, "SMB", "SMB/PsExec", "PsExec/远程服务", "远程登录")) {
					continue
				}
				if isWinRMIn && !edgeHasAnyTech(acc, "WinRM", "远程登录") {
					continue
				}
				var candidates []int64
				if isSvcExec {
					candidates = acc.inboundTimes
				} else {
					candidates = append(candidates, acc.outboundTimes...)
					candidates = append(candidates, acc.inboundTimes...)
				}
				for _, refUnix := range candidates {
					if refUnix <= 0 {
						continue
					}
					diff := unix - refUnix
					if diff < -int64(clockSkewAlertThreshold.Seconds()) || diff > int64(corrWin.Seconds()) {
						continue
					}
					absDiff := diff
					if absDiff < 0 {
						absDiff = -absDiff
					}
					if absDiff < bestDelta {
						bestDelta = absDiff
						best = acc
					}
				}
			}
			if best == nil {
				continue
			}
			tech := "WinRM"
			if isSvcExec {
				tech = "PsExec/远程服务"
			}
			edgeRisk := maxRisk(e.RiskLevel, model.RiskMedium)
			detail := fmt.Sprintf("[%s EventID=%d] %s：%s", e.Channel, e.EventID, e.Category, e.Detail)
			addEdgeEvidence(best, tech, edgeRisk, acct, best.edge.SourceIP, firstIP(dst.host.LocalIPs), 0, unix, tstr,
				model.CaseEvidence{HostID: dst.host.ID, Hostname: dst.host.Hostname, Source: model.DimLogAudit, Detail: detail, Time: tstr},
				false, true)
		}
	}

	// 整理所有横向边、计算置信度、检查时间窗与时钟偏差。
	edgeList := make([]*edgeAccum, 0, len(edges))
	for _, acc := range edges {
		edgeList = append(edgeList, acc)
	}
	sort.Slice(edgeList, func(i, j int) bool {
		a, b := edgeList[i], edgeList[j]
		if a.edge.FromExternal != b.edge.FromExternal {
			return !a.edge.FromExternal // 主机间横向边排在前面
		}
		if a.edge.FromID != b.edge.FromID {
			return a.edge.FromID < b.edge.FromID
		}
		return a.edge.ToID < b.edge.ToID
	})

	for i, acc := range edgeList {
		acc.edge.ID = fmt.Sprintf("E%d", i+1)
		techs := sortedKeys(acc.techniques)
		acc.edge.Technique = strings.Join(techs, " / ")

		var reasons []string
		if acc.edge.FromExternal {
			acc.edge.Confidence = model.PathEvidenced
			reasons = append(reasons, fmt.Sprintf("目标主机日志记录来自外部地址 %s 的可疑入站行为", acc.edge.FromLabel))
		} else {
			switch {
			case acc.hasOutbound && acc.hasInbound:
				acc.edge.Confidence = model.PathEvidenced
				reasons = append(reasons, "源主机出站与目标主机入站双端证据均匹配")
			case acc.hasInbound && acc.hostSourceHit:
				acc.edge.Confidence = model.PathEvidenced
				reasons = append(reasons, "目标主机日志直接观测到来自源主机 IP 的入站记录（源主机侧未见对应出站记录）")
			case acc.hasOutbound && acc.hostSourceHit:
				acc.edge.Confidence = model.PathEvidenced
				reasons = append(reasons, "源主机活动连接直接指向目标主机 IP（目标主机侧未见对应入站记录）")
			default:
				acc.edge.Confidence = model.PathInferred
				reasons = append(reasons, "仅源主机命令/持久化文本引用了目标主机，目标主机侧未见对应入站日志，按推测标记")
			}

			// 双端均有时间戳时检查时钟偏差与时间窗。
			if acc.outboundUnix > 0 && acc.inboundUnix > 0 {
				delta := time.Duration(acc.inboundUnix-acc.outboundUnix) * time.Second
				if delta < -clockSkewAlertThreshold {
					out.Gaps = append(out.Gaps, model.CaseGap{
						Scope:    "clock_skew",
						HostID:   acc.edge.ToID,
						Hostname: acc.edge.ToLabel,
						Reason:   fmt.Sprintf("横向边 %s（%s → %s）目标端入站时间早于源端出站时间 %s", acc.edge.ID, acc.edge.FromLabel, acc.edge.ToLabel, (-delta).Round(time.Second)),
						Impact:   "两台主机可能存在时钟偏差或时区不一致，审阅跨主机时间线顺序时请校准时间基准。",
					})
					reasons = append(reasons, "存在跨主机时钟/时区偏差迹象")
				} else if opt.Window > 0 && delta > opt.Window {
					acc.edge.Confidence = model.PathInferred
					reasons = []string{fmt.Sprintf("源主机出站与目标主机入站时间差 %s 超出设定的 %d 小时关联窗口，降级为推测", delta.Round(time.Minute), windowHours)}
				}
			}
		}

		acc.edge.Reason = strings.Join(reasons, "；")
		out.LateralEdges = append(out.LateralEdges, acc.edge)
	}

	// 3. 跨主机共享指标与密码喷洒聚合。
	out.SharedIndicators = collectSharedIndicators(ctxs, ipToHosts)

	// 将跨主机密码喷洒中未纳入扫描的内网攻击源补录进 UnscannedPeers（即使单机失败次数较少仅标为 low）。
	hostByID := make(map[string]*hostContext, len(ctxs))
	for _, c := range ctxs {
		hostByID[c.host.ID] = c
	}
	for _, ind := range out.SharedIndicators {
		if ind.Kind != model.IndicatorPasswordSpray {
			continue
		}
		ip, ok := parseValidNonLoopbackIP(ind.Value)
		if !ok || !isInternalIP(ip) || len(ipToHosts[ip.String()]) > 0 {
			continue
		}
		for _, hid := range ind.HostIDs {
			if hc, exists := hostByID[hid]; exists {
				recordUnscannedPeer(ip.String(), 0, "密码喷洒", hc, false, ind.RiskLevel,
					fmt.Sprintf("未扫描内网主机 %s 对 %s(%s) 等 %d 台主机发起跨主机密码喷洒", ip.String(), hc.host.ID, hc.host.Hostname, len(ind.HostIDs)))
			}
		}
	}

	// 4. 整理未扫描内网对端。
	for _, ip := range sortedMapKeys(peers) {
		p := peers[ip]
		dir := "outbound"
		if p.hasOut && p.hasIn {
			dir = "both"
		} else if p.hasIn {
			dir = "inbound"
		}
		var hIDs, hNames []string
		for _, id := range sortedMapKeys(p.hostIDs) {
			hIDs = append(hIDs, id)
			hNames = append(hNames, p.hostIDs[id])
		}
		var ports []uint32
		for port := range p.ports {
			ports = append(ports, port)
		}
		sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
		out.UnscannedPeers = append(out.UnscannedPeers, model.UnscannedPeer{
			IP:                p.ip,
			Ports:             ports,
			Protocols:         sortedKeys(p.protocols),
			SeenFromHostIDs:   hIDs,
			SeenFromHostnames: hNames,
			Direction:         dir,
			RiskLevel:         p.risk,
			Reason:            strings.Join(p.reasons, "；"),
		})
	}
	if len(out.UnscannedPeers) > 0 {
		out.Gaps = append(out.Gaps, model.CaseGap{
			Scope:  "unscanned_peer",
			Reason: fmt.Sprintf("发现 %d 台与已扫描主机存在可疑/横向交互但未纳入扫描的内网主机", len(out.UnscannedPeers)),
			Impact: "攻击链可能继续向这些主机延伸或由其发起，建议补充采集并重新运行关联。",
		})
	}

	// 5. 角色归类与多跳横向路径重建。
	assignHostRoles(ctxs, out.LateralEdges)
	for _, c := range ctxs {
		out.Hosts = append(out.Hosts, c.host)
	}
	out.LateralChains = buildLateralChains(out.Hosts, out.LateralEdges)

	// 6. 案件级统一时间线。
	timed, untimed, truncated := buildCaseTimeline(ctxs, out.LateralEdges, out.SharedIndicators, maxTL)
	out.Timeline = timed
	out.UntimedTimeline = untimed
	if truncated > 0 {
		out.Gaps = append(out.Gaps, model.CaseGap{
			Scope:  "host_coverage",
			Reason: fmt.Sprintf("案件统一时间线超出上限（%d 条），已截断最早的 %d 条事件", maxTL, truncated),
			Impact: "如需完整早期事件，请调大时间线保留上限或按主机单独复核原始报告。",
		})
	}

	// 7. 汇总统计与研判叙事。
	out.Summary = buildCaseSummary(&out)
	return out
}

func extractHostLocalIPs(r *model.ScanResult) map[string]bool {
	ips := make(map[string]bool)
	for _, c := range r.Connections {
		if ip, ok := parseValidNonLoopbackIP(c.LocalAddr); ok {
			ips[ip.String()] = true
		}
	}
	for _, nr := range r.NetRecon {
		if !strings.EqualFold(nr.Kind, "Listen") {
			continue
		}
		if host, _, err := net.SplitHostPort(strings.TrimSpace(nr.Value)); err == nil {
			if ip, ok := parseValidNonLoopbackIP(host); ok {
				ips[ip.String()] = true
			}
		} else if ip, ok := parseValidNonLoopbackIP(nr.Value); ok {
			ips[ip.String()] = true
		}
	}
	return ips
}

func parseValidNonLoopbackIP(raw string) (netip.Addr, bool) {
	ip := shared.CorrelationIP(strings.TrimSpace(raw))
	if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return netip.Addr{}, false
	}
	return ip, true
}

func isInternalIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	if ip.IsPrivate() {
		return true
	}
	// RFC 6598 CGNAT 100.64.0.0/10
	if ip.Is4() {
		b := ip.As4()
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return true
		}
	}
	return false
}

func countHostRisks(r *model.ScanResult) (high, med, low int) {
	if r.Summary.HighCount > 0 || r.Summary.MediumCount > 0 || r.Summary.LowCount > 0 {
		return r.Summary.HighCount, r.Summary.MediumCount, r.Summary.LowCount
	}
	bump := func(l model.RiskLevel) {
		switch l {
		case model.RiskHigh:
			high++
		case model.RiskMedium:
			med++
		case model.RiskLow:
			low++
		}
	}
	for _, x := range r.Processes {
		bump(x.RiskLevel)
	}
	for _, x := range r.Connections {
		bump(x.RiskLevel)
	}
	for _, x := range r.Persistence {
		bump(x.RiskLevel)
	}
	for _, x := range r.Accounts {
		bump(x.RiskLevel)
	}
	for _, x := range r.EventLogs {
		bump(x.RiskLevel)
	}
	for _, x := range r.FileTimeline {
		bump(x.RiskLevel)
	}
	for _, x := range r.WebLogs {
		bump(x.RiskLevel)
	}
	for _, x := range r.CmdHistory {
		bump(x.RiskLevel)
	}
	for _, x := range r.Integrity {
		bump(x.RiskLevel)
	}
	for _, x := range r.RuleHits {
		bump(x.RiskLevel)
	}
	for _, x := range r.MemShell {
		bump(x.RiskLevel)
	}
	for _, x := range r.ExecArtifacts {
		bump(x.RiskLevel)
	}
	for _, x := range r.NetRecon {
		bump(x.RiskLevel)
	}
	return high, med, low
}

func summarizeHostCoverage(r *model.ScanResult) model.CaseHostCoverage {
	var cov model.CaseHostCoverage
	for _, c := range r.Coverage {
		if c.Status == model.CoverageSkipped {
			cov.SkippedDims = append(cov.SkippedDims, c.Dimension)
		}
	}
	cov.TimeoutCount = len(r.Timeouts)
	cov.UnsupportedCount = len(r.Unsupported)
	for _, s := range r.Sources {
		if s.Incomplete() {
			cov.IncompleteSources++
		}
	}
	if r.Runtime.Kind != "" {
		cov.RuntimeScope = r.Runtime.Headline()
		if r.Runtime.Isolated {
			cov.RuntimeWarning = "运行于受限环境（" + r.Runtime.Headline() + "），结果仅代表隔离视图而非完整宿主机"
		}
	}
	return cov
}

func isCaseRisk(l model.RiskLevel) bool {
	return l == model.RiskHigh || l == model.RiskMedium
}

func riskRank(l model.RiskLevel) int {
	switch l {
	case model.RiskHigh:
		return 3
	case model.RiskMedium:
		return 2
	case model.RiskLow:
		return 1
	default:
		return 0
	}
}

func normalizeFilePathKey(raw string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), `\`, `/`))
}

// isCorrelatableFileHash 判断 FileTimeline 条目的 SHA256 是否适合作为跨主机共享恶意哈希指标。
// 同镜像/同发行版主机的包管理解包、/etc/skel 复制或 Windows 内置系统任务/AppRepository 会产生完全相同的系统文件哈希，
// 仅保留高危文件（内置系统目录需具备明确恶意信号），或非系统目录且非纯时间戳倒挂的可疑落地文件（如 /tmp/implant.sh）。
func isCorrelatableFileHash(f model.FileTimelineItem) bool {
	p := normalizeFilePathKey(f.Path)
	for _, builtinPrefix := range []string{
		"c:/windows/system32/tasks/microsoft/windows/",
		"c:/windows/winsxs/",
		"c:/windows/servicing/",
		"c:/programdata/microsoft/windows/apprepository/",
	} {
		if strings.HasPrefix(p, builtinPrefix) {
			return hasCorrelatableBuiltinFileReason(p, f.RiskReasons)
		}
	}
	if f.RiskLevel == model.RiskHigh {
		return true
	}
	if f.RiskLevel != model.RiskMedium || f.Timestomp {
		return false
	}
	if strings.HasPrefix(p, "/usr/local/") || strings.HasSuffix(p, "/desktop.ini") {
		return hasSuspiciousFileReason(f.RiskReasons)
	}
	for _, prefix := range []string{
		"/etc/", "/usr/", "/lib/", "/lib64/", "/var/lib/", "/boot/",
		"c:/windows/",
		"c:/programdata/microsoft/windows/",
		"c:/program files/windowsapps/",
		"c:/program files/windows defender/",
		"c:/program files/common files/microsoft shared/",
		"c:/program files (x86)/common files/microsoft shared/",
	} {
		if strings.HasPrefix(p, prefix) {
			return false
		}
	}
	return true
}

func hasSuspiciousFileReason(reasons []string) bool {
	for _, r := range reasons {
		for _, kw := range []string{"可疑关键词", "伪装", "恶意", "挖矿", "高熵", "Webshell", "隐藏", "隐蔽"} {
			if strings.Contains(r, kw) {
				return true
			}
		}
	}
	return false
}

// hasCorrelatableBuiltinFileReason 用于 Windows 内置系统目录（Tasks\Microsoft\Windows、AppRepository 等），
// 保留真正的恶意/可疑信号（含 backdoor/高熵/伪装/IOC 等），仅排除内置组件名本身触发的关键词误报（ShellExperienceHost、ExploitGuard）。
func hasCorrelatableBuiltinFileReason(normalizedPath string, reasons []string) bool {
	for _, r := range reasons {
		if isBuiltinWindowsFilenameKeywordFP(normalizedPath, r) {
			continue
		}
		for _, kw := range []string{"可疑关键词", "伪装", "恶意", "挖矿", "高熵", "Webshell", "后门", "IOC", "隐藏", "隐蔽"} {
			if strings.Contains(r, kw) {
				return true
			}
		}
	}
	return false
}

func isBuiltinWindowsFilenameKeywordFP(normalizedPath, reason string) bool {
	if !strings.Contains(reason, "文件名含可疑关键词") {
		return false
	}
	lowReason := strings.ToLower(reason)
	if strings.Contains(lowReason, "shell") &&
		strings.HasPrefix(normalizedPath, "c:/programdata/microsoft/windows/apprepository/microsoft.windows.shellexperiencehost_") &&
		strings.HasSuffix(normalizedPath, ".xml") {
		return true
	}
	if strings.Contains(lowReason, "exploit") &&
		normalizedPath == "c:/windows/system32/tasks/microsoft/windows/exploitguard/exploitguard mdm policy refresh" {
		return true
	}
	return false
}

func isAcceptedServerConn(src *hostContext, c model.Connection) bool {
	_, remoteIsLat := lateralPortTech(c.RemotePort)
	_, localIsLat := lateralPortTech(c.LocalPort)
	if src.listenPorts[c.LocalPort] && !remoteIsLat {
		return true
	}
	if localIsLat && !remoteIsLat && c.RemotePort >= 1024 {
		return true
	}
	return false
}

func lateralPortTech(port uint32) (string, bool) {
	switch port {
	case 22:
		return "SSH", true
	case 3389:
		return "RDP", true
	case 445, 139:
		return "SMB", true
	case 5985, 5986:
		return "WinRM", true
	case 135:
		return "WMI/RPC", true
	case 88, 389, 636, 3268:
		return "Kerberos/AD", true
	case 1433:
		return "MSSQL", true
	case 3306:
		return "MySQL", true
	case 5432:
		return "PostgreSQL", true
	case 6379:
		return "Redis", true
	case 2375, 2376:
		return "Docker API", true
	case 80, 443, 8080, 8443:
		return "HTTP/Web", false
	default:
		return "", false
	}
}

var (
	reEventIPField      = regexp.MustCompile(`(?i)(?:来源IP|Source Network Address|IpAddress|SourceAddress|ClientAddress|WorkstationIP|Address|Param3|src|rhost|addr|from|(?:^|[^a-zA-Z0-9_])IP)\s*[:=]\s*([0-9a-fA-F:.]+)`)
	reEventAccountField = regexp.MustCompile(`(?i)(?:TargetUserName|AccountName|User|Param1|登录账号|账号)\s*[:=]\s*([^\s;,；，]+)`)
	reIPv4Token         = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reSHA256            = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

func extractEventSource(e model.EventLogItem) (account string, ip netip.Addr) {
	winAcct, winIP := shared.WinLogonIdentity(e.Detail)
	if winAcct != "" {
		account = winAcct
	}
	if winIP.IsValid() {
		if valid, ok := parseValidNonLoopbackIP(winIP.String()); ok {
			ip = valid
		}
	}
	if !ip.IsValid() || account == "" {
		id := shared.EventLoginIdentity(e.Detail)
		if account == "" && id.User != "" {
			account = id.User
		}
		if !ip.IsValid() && id.IP.IsValid() {
			if valid, ok := parseValidNonLoopbackIP(id.IP.String()); ok {
				ip = valid
			}
		}
	}
	if account == "" {
		for _, m := range reEventAccountField.FindAllStringSubmatch(e.Detail, -1) {
			if cand := normalizeAccount(m[1]); cand != "" {
				account = cand
				break
			}
		}
	}
	if !ip.IsValid() {
		for _, m := range reEventIPField.FindAllStringSubmatch(e.Detail, -1) {
			if valid, ok := parseValidNonLoopbackIP(m[1]); ok {
				ip = valid
				break
			}
		}
	}
	return normalizeAccount(account), ip
}

func isWinRMChannel(ch string) bool {
	return strings.Contains(strings.ToLower(ch), "winrm")
}

func isCloudAuditEvent(e model.EventLogItem) bool {
	ch := strings.ToLower(strings.TrimSpace(e.Channel))
	if ch == "" {
		return false
	}
	for _, kw := range []string{"cloudtrail", "actiontrail", "cloudaudit", "cloud audit", "huawei cts", "azure activity", "gcp audit"} {
		if strings.Contains(ch, kw) {
			return true
		}
	}
	return false
}

func isOutboundOnlyEvent(e model.EventLogItem) bool {
	if e.EventID == 4648 || strings.Contains(e.Category, "显式凭据") {
		return true
	}
	return isWinRMChannel(e.Channel) && e.EventID == 6
}

func isSuspiciousRemoteServiceEvent(e model.EventLogItem) bool {
	if e.RiskLevel == model.RiskHigh {
		return true
	}
	low := strings.ToLower(e.Detail + " " + e.Category)
	for _, kw := range []string{"cmd.exe", "powershell", "pwsh", "admin$", "ipc$", "c$", "psexesvc", "paexec", "remcom", "%comspec%", "rundll32", "mshta"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func edgeHasAnyTech(acc *edgeAccum, techs ...string) bool {
	for _, t := range techs {
		if acc.techniques[t] {
			return true
		}
	}
	return false
}

func isLateralEvent(e model.EventLogItem) bool {
	switch e.EventID {
	case 4624, 4625, 4768, 4769, 4776, 5140, 5145, 7045, 4697, 4698, 21, 22, 25, 1149:
		return true
	}
	if isWinRMChannel(e.Channel) && (e.EventID == 91 || e.EventID == 169) {
		return true
	}
	cat := strings.ToLower(e.Category)
	for _, kw := range []string{"登录", "爆破", "rdp", "smb", "psexec", "wmi", "winrm", "ssh", "横向", "远程", "kerberos", "ntlm", "dcsync", "web"} {
		if strings.Contains(cat, kw) {
			return true
		}
	}
	return false
}

func isExternalEntryEvent(e model.EventLogItem) bool {
	if e.EventID == 4624 || e.EventID == 4625 {
		return true
	}
	cat := strings.ToLower(e.Category)
	for _, kw := range []string{"登录", "爆破", "ssh", "rdp", "web", "入侵"} {
		if strings.Contains(cat, kw) {
			return true
		}
	}
	return false
}

func isFailedLoginEvent(e model.EventLogItem) bool {
	if e.EventID == 4625 {
		return true
	}
	cat := strings.ToLower(e.Category)
	det := strings.ToLower(e.Detail)
	if strings.Contains(cat, "爆破") || strings.Contains(cat, "登录失败") || strings.Contains(cat, "失败") && strings.Contains(cat, "登录") {
		return true
	}
	return strings.Contains(det, "failed password") || strings.Contains(det, "invalid user") || strings.Contains(det, "authentication failure")
}

func inferEventTechnique(e model.EventLogItem) string {
	text := strings.ToLower(e.Category + " " + e.Detail + " " + e.Channel)
	switch {
	case strings.Contains(text, "psexec") || e.EventID == 7045 || e.EventID == 4697:
		return "PsExec/远程服务"
	case strings.Contains(text, "rdp") || strings.Contains(text, "terminalservices") ||
		strings.Contains(text, "logontype=10") || strings.Contains(text, "类型=10") || strings.Contains(text, "type 10") || strings.Contains(text, "type=10") ||
		strings.Contains(text, "远程桌面") || e.EventID == 1149:
		return "RDP"
	case strings.Contains(text, "smb") || e.EventID == 5140 || e.EventID == 5145 || strings.Contains(text, "admin$") || strings.Contains(text, "ipc$"):
		return "SMB"
	case strings.Contains(text, "winrm") || strings.Contains(text, "wsman"):
		return "WinRM"
	case strings.Contains(text, "wmi"):
		return "WMI/RPC"
	case strings.Contains(text, "dcsync") || strings.Contains(text, "kerberos") || strings.Contains(text, "ntlm") || e.EventID == 4768 || e.EventID == 4769:
		return "Kerberos/AD"
	case strings.Contains(text, "ssh") || strings.Contains(text, "sshd"):
		return "SSH"
	case strings.Contains(text, "web"):
		return "Web攻击"
	default:
		return "远程登录"
	}
}

func inferCommandTechnique(cmd string) string {
	low := strings.ToLower(cmd)
	switch {
	case strings.Contains(low, "ssh ") || strings.Contains(low, "scp ") || strings.Contains(low, "sftp ") || strings.Contains(low, "sshpass"):
		return "SSH"
	case strings.Contains(low, "psexec") || strings.Contains(low, "smbclient") || strings.Contains(low, "smbexec") || strings.Contains(low, "net use") || strings.Contains(low, `\\`):
		return "SMB/PsExec"
	case strings.Contains(low, "wmic") || strings.Contains(low, "wmiexec"):
		return "WMI/RPC"
	case strings.Contains(low, "winrs") || strings.Contains(low, "evil-winrm") || strings.Contains(low, "enter-pssession") || strings.Contains(low, "invoke-command") || strings.Contains(low, "/wsman") || strings.Contains(low, "winrm"):
		return "WinRM"
	case strings.Contains(low, "mstsc") || strings.Contains(low, "xfreerdp") || strings.Contains(low, "rdesktop"):
		return "RDP"
	case strings.Contains(low, "curl") || strings.Contains(low, "wget") || strings.Contains(low, "http://") || strings.Contains(low, "https://"):
		return "HTTP/Web"
	default:
		return "命令/工具横向"
	}
}

func isLateralCommand(cmd string) bool {
	low := strings.ToLower(cmd)
	for _, kw := range []string{"ssh ", "scp ", "sftp ", "sshpass", "psexec", "smbclient", "smbexec", "wmiexec", "wmic", "winrs", "evil-winrm", "net use", "mstsc", "xfreerdp", "impacket", "chisel", "frpc", "proxychains"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func matchHostTarget(text string, dst *hostContext, unambiguousIP map[string]int) string {
	for _, ip := range dst.host.LocalIPs {
		if idx, ok := unambiguousIP[ip]; ok && idx == dst.idx {
			if containsToken(text, ip) {
				return ip
			}
		}
	}
	hn := strings.TrimSpace(dst.host.Hostname)
	if len(hn) >= 4 && containsTokenFold(text, hn) {
		return hn
	}
	return ""
}

func containsToken(text, token string) bool {
	if token == "" {
		return false
	}
	start := 0
	for {
		idx := strings.Index(text[start:], token)
		if idx < 0 {
			return false
		}
		pos := start + idx
		end := pos + len(token)
		leftOK := pos == 0 || !isTokenChar(text[pos-1])
		rightOK := end == len(text) || !isTokenChar(text[end])
		if leftOK && rightOK {
			return true
		}
		start = pos + 1
	}
}

func containsTokenFold(text, token string) bool {
	return containsToken(strings.ToLower(text), strings.ToLower(token))
}

func isTokenChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-' || b == '.'
}

func extractIPsFromText(text string) []string {
	matches := reIPv4Token.FindAllString(text, -1)
	seen := make(map[string]bool)
	var out []string
	for _, m := range matches {
		if ip, ok := parseValidNonLoopbackIP(m); ok {
			s := ip.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

func inferHostLocation(r *model.ScanResult) *time.Location {
	validOffset := func(sec int64) (*time.Location, bool) {
		if sec < -12*3600 || sec > 14*3600 || sec%900 != 0 {
			return nil, false
		}
		if sec == 0 {
			return time.UTC, true
		}
		return time.FixedZone("", int(sec)), true
	}
	for _, f := range r.FileTimeline {
		if f.ModUnix > 0 && f.ModTime != "" {
			if parsed, err := time.Parse("2006-01-02 15:04:05", strings.TrimSpace(f.ModTime)); err == nil {
				if loc, ok := validOffset(parsed.Unix() - f.ModUnix); ok {
					return loc
				}
			}
		}
	}
	for _, ev := range r.Timeline {
		if ev.Unix > 0 && ev.Time != "" {
			if parsed, err := time.Parse("2006-01-02 15:04:05", strings.TrimSpace(ev.Time)); err == nil {
				if loc, ok := validOffset(parsed.Unix() - ev.Unix); ok {
					return loc
				}
			}
		}
	}
	zonedLayouts := []string{time.RFC3339, "02/Jan/2006:15:04:05 -0700"}
	tryZoned := func(s string) (*time.Location, bool) {
		s = strings.TrimSpace(s)
		if s == "" {
			return nil, false
		}
		for _, layout := range zonedLayouts {
			if t, err := time.Parse(layout, s); err == nil {
				_, off := t.Zone()
				return validOffset(int64(off))
			}
		}
		return nil, false
	}
	if loc, ok := tryZoned(r.ScanTime); ok {
		return loc
	}
	for _, w := range r.WebLogs {
		if loc, ok := tryZoned(firstNonEmptyStr(w.SampleTime, w.LastTime)); ok {
			return loc
		}
	}
	for _, e := range r.EventLogs {
		if loc, ok := tryZoned(e.Time); ok {
			return loc
		}
	}
	return time.UTC
}

// webLogLocation 返回解析某条 WebLogItem 时间戳应使用的时区。
// IIS W3C 日志（W3SVC / inetpub / u_ex*.log）默认以 UTC 落盘且不带时区后缀，不能按宿主机本地时区偏移。
func webLogLocation(w model.WebLogItem, hostLoc *time.Location) *time.Location {
	for _, src := range []string{w.Source, w.SampleSource} {
		low := strings.ToLower(strings.ReplaceAll(src, `\`, `/`))
		if strings.Contains(low, "w3svc") || strings.Contains(low, "inetpub") || strings.Contains(low, "/u_ex") || strings.HasPrefix(low, "u_ex") || strings.Contains(low, "iis") {
			return time.UTC
		}
	}
	return hostLoc
}

func parseEventUnixInLoc(stamp string, loc *time.Location) (int64, string) {
	stamp = strings.TrimSpace(stamp)
	if stamp == "" {
		return 0, ""
	}
	if loc == nil {
		loc = time.UTC
	}
	if t, ok := shared.ParseFlexTimeInLocation(stamp, loc); ok {
		return t.Unix(), t.UTC().Format("2006-01-02 15:04:05")
	}
	return 0, stamp
}

func normalizeAccount(raw string) string {
	s := strings.ToLower(strings.Trim(strings.TrimSpace(raw), `"'`))
	s = strings.TrimPrefix(s, `.\`)
	if s == "" || s == "-" || s == "?" || s == "(null)" || s == "n/a" || s == "unknown" || s == "unset" || strings.HasPrefix(s, "?<") {
		return ""
	}
	return s
}

var builtinAccounts = map[string]bool{
	"root":                         true,
	"system":                       true,
	"localsystem":                  true,
	"localservice":                 true,
	"networkservice":               true,
	`nt authority\system`:          true,
	`nt authority\localservice`:    true,
	`nt authority\networkservice`:  true,
	`nt authority\anonymous logon`: true,
	"local service":                true,
	"network service":              true,
	"anonymous logon":              true,
	"administrator":                true,
	"admin":                        true,
	"nobody":                       true,
	"www-data":                     true,
	"nginx":                        true,
	"apache":                       true,
	"daemon":                       true,
	"sshd":                         true,
	"dbus":                         true,
	"systemd-network":              true,
	"systemd-resolve":              true,
	"polkitd":                      true,
	"postfix":                      true,
	"mysql":                        true,
	"postgres":                     true,
	"redis":                        true,
	"docker":                       true,
	"ubuntu":                       true,
	"ec2-user":                     true,
	"centos":                       true,
}

func collectSharedIndicators(ctxs []*hostContext, ipToHosts map[string][]int) []model.SharedIndicator {
	accums := make(map[string]*indicatorAccum)
	add := func(kind, kindLabel, value string, c *hostContext, risk model.RiskLevel, unix int64, tstr, source, detail string) {
		if value == "" {
			return
		}
		key := kind + "|" + strings.ToLower(value)
		acc, ok := accums[key]
		if !ok {
			acc = &indicatorAccum{
				kind:      kind,
				kindLabel: kindLabel,
				value:     value,
				hosts:     make(map[string]string),
				risk:      risk,
				evSeen:    make(map[string]bool),
			}
			accums[key] = acc
		}
		acc.hosts[c.host.ID] = c.host.Hostname
		acc.count++
		if riskRank(risk) > riskRank(acc.risk) {
			acc.risk = risk
		}
		if unix > 0 {
			if acc.firstUnix == 0 || unix < acc.firstUnix {
				acc.firstUnix = unix
				acc.firstTime = tstr
			}
			if unix > acc.lastUnix {
				acc.lastUnix = unix
				acc.lastTime = tstr
			}
		}
		sig := c.host.ID + "|" + source + "|" + detail + "|" + tstr
		if !acc.evSeen[sig] && len(acc.evidence) < 20 {
			acc.evSeen[sig] = true
			acc.evidence = append(acc.evidence, model.CaseEvidence{
				HostID:   c.host.ID,
				Hostname: c.host.Hostname,
				Source:   source,
				Detail:   detail,
				Time:     tstr,
			})
		}
	}

	// 预收集「至少在一台主机上具备高危/可疑落地证据」的 FileTimeline SHA256，
	// 使同一恶意载荷在其他主机被改名/落入 /usr/local/ 等目录时仍能跨主机命中；
	// 不把 Process.SHA256 纳入此集合，避免 curl/bash/python 等系统解释器因可疑命令行被标高危后污染文件哈希匹配。
	correlatableHashes := make(map[string]bool)
	for _, c := range ctxs {
		riskyPersistPaths := make(map[string]bool)
		for _, p := range c.res.Persistence {
			if !isCaseRisk(p.RiskLevel) {
				continue
			}
			if loc := normalizeFilePathKey(p.Location); loc != "" {
				riskyPersistPaths[loc] = true
			}
		}
		for _, f := range c.res.FileTimeline {
			if !riskyPersistPaths[normalizeFilePathKey(f.Path)] && !isCorrelatableFileHash(f) {
				continue
			}
			if h := strings.ToLower(strings.TrimSpace(f.SHA256)); reSHA256.MatchString(h) {
				correlatableHashes[h] = true
			}
		}
	}

	for _, c := range ctxs {
		// 1. 共同攻击源 IP & 密码喷洒/跨主机撞库。
		for _, e := range c.res.EventLogs {
			if e.Channel == "correlation" {
				continue
			}
			acct, srcIP := extractEventSource(e)
			unix, tstr := parseEventUnixInLoc(e.Time, c.loc)

			addedFromFailures := false
			if isFailedLoginEvent(e) && len(e.LoginFailures) > 0 {
				for _, lf := range e.LoginFailures {
					if !lf.Identity.IP.IsValid() || lf.Identity.IP.IsLoopback() || lf.Identity.IP.IsUnspecified() {
						continue
					}
					addedFromFailures = true
					ipStr := lf.Identity.IP.Unmap().String()
					lfUnix, lfTime := unix, tstr
					if !lf.Last.IsZero() {
						lfUnix = lf.Last.Unix()
						lfTime = lf.Last.UTC().Format("2006-01-02 15:04:05")
					}
					lfRisk := model.RiskMedium
					if !lf.Qualified.IsZero() {
						lfRisk = model.RiskHigh
					}
					lfAcct := normalizeAccount(lf.Identity.User)
					add(model.IndicatorPasswordSpray, "跨主机密码喷洒/撞库", ipStr, c, lfRisk, lfUnix, lfTime,
						model.DimLogAudit, fmt.Sprintf("%s（账号=%s）", e.Category, firstNonEmptyStr(lfAcct, "未知")))
				}
			}
			if !addedFromFailures && srcIP.IsValid() {
				ipStr := srcIP.String()
				if isFailedLoginEvent(e) {
					sprayRisk := maxRisk(e.RiskLevel, model.RiskMedium)
					// Linux auth 汇总事件的 Detail 仅采样最后一条失败日志，避免把整机累计高危直接归因到单个末条来源 IP。
					if strings.EqualFold(e.Channel, "auth") && strings.Contains(e.Category, "登录失败") {
						sprayRisk = model.RiskMedium
					}
					add(model.IndicatorPasswordSpray, "跨主机密码喷洒/撞库", ipStr, c, sprayRisk, unix, tstr,
						model.DimLogAudit, fmt.Sprintf("%s（账号=%s）", e.Category, firstNonEmptyStr(acct, "未知")))
				} else if isCaseRisk(e.RiskLevel) && len(ipToHosts[ipStr]) == 0 {
					add(model.IndicatorAttackerIP, "共同攻击源 IP", ipStr, c, e.RiskLevel, unix, tstr,
						model.DimLogAudit, fmt.Sprintf("[%s] %s：%s", e.Channel, e.Category, truncateText(e.Detail, 140)))
				}
			}

			// 跨主机可疑账号（排除常规内置账号，除非是新建后门账号）。
			if acct != "" && isCaseRisk(e.RiskLevel) {
				isNewAcct := e.EventID == 4720 || strings.Contains(e.Category, "新建用户") || strings.Contains(e.Category, "创建账号")
				if !builtinAccounts[acct] || isNewAcct {
					add(model.IndicatorAccount, "跨主机可疑账号", acct, c, e.RiskLevel, unix, tstr,
						model.DimLogAudit, fmt.Sprintf("%s：%s", e.Category, truncateText(e.Detail, 140)))
				}
			}
		}

		for _, w := range c.res.WebLogs {
			if !isCaseRisk(w.RiskLevel) {
				continue
			}
			if ip, ok := parseValidNonLoopbackIP(w.ClientIP); ok {
				ipStr := ip.String()
				if len(ipToHosts[ipStr]) == 0 {
					unix, tstr := parseEventUnixInLoc(firstNonEmptyStr(w.SampleTime, w.LastTime), webLogLocation(w, c.loc))
					add(model.IndicatorAttackerIP, "共同攻击源 IP", ipStr, c, w.RiskLevel, unix, tstr,
						model.DimWebLog, fmt.Sprintf("Web攻击（请求=%d 样本=%s）", w.Hits, w.SamplePath))
				}
			}
		}

		// 2. 共同外联 C2 IP。
		for _, conn := range c.res.Connections {
			if !isCaseRisk(conn.RiskLevel) {
				continue
			}
			if ip, ok := parseValidNonLoopbackIP(conn.RemoteAddr); ok {
				ipStr := ip.String()
				if len(ipToHosts[ipStr]) == 0 {
					add(model.IndicatorC2IP, "共同外联 C2", ipStr, c, conn.RiskLevel, 0, "",
						model.DimNetwork, fmt.Sprintf("进程 %s(PID=%d) → %s:%d (%s)", conn.ProcessName, conn.PID, ipStr, conn.RemotePort, conn.Status))
				}
			}
		}

		// 3. 跨主机相同恶意文件 SHA256 哈希。
		for _, p := range c.res.Processes {
			if !isCaseRisk(p.RiskLevel) {
				continue
			}
			h := strings.ToLower(strings.TrimSpace(p.SHA256))
			if reSHA256.MatchString(h) {
				var unix int64
				var tstr string
				if p.CreateTime > 0 {
					t := time.UnixMilli(p.CreateTime)
					unix = t.Unix()
					tstr = t.Format("2006-01-02 15:04:05")
				}
				add(model.IndicatorFileHash, "跨主机相同恶意哈希", h, c, p.RiskLevel, unix, tstr,
					model.DimProcess, fmt.Sprintf("进程 %s(PID=%d) %s", p.Name, p.PID, p.Exe))
			}
		}
		for _, f := range c.res.FileTimeline {
			h := strings.ToLower(strings.TrimSpace(f.SHA256))
			if !reSHA256.MatchString(h) || !correlatableHashes[h] {
				continue
			}
			unix, tstr := f.ModUnix, f.ModTime
			if f.Timestomp && f.TrustUnix > 0 {
				unix, tstr = f.TrustUnix, f.TrustTime
			}
			if unix > 0 {
				tstr = time.Unix(unix, 0).UTC().Format("2006-01-02 15:04:05")
			}
			add(model.IndicatorFileHash, "跨主机相同恶意哈希", h, c, f.RiskLevel, unix, tstr,
				model.DimFileTimeline, fmt.Sprintf("落地文件 %s", f.Path))
		}

		// 4. 跨主机可疑本地账号与命令历史用户。
		for _, a := range c.res.Accounts {
			if !isCaseRisk(a.RiskLevel) {
				continue
			}
			acct := normalizeAccount(a.Username)
			if acct == "" {
				continue
			}
			unix, tstr := parseEventUnixInLoc(a.LastChange, c.loc)
			add(model.IndicatorAccount, "跨主机可疑账号", acct, c, a.RiskLevel, unix, tstr,
				model.DimAccounts, fmt.Sprintf("异常账号（UID=%d %s）", a.UID, strings.Join(a.RiskReasons, "；")))
		}
		for _, cmd := range c.res.CmdHistory {
			if !isCaseRisk(cmd.RiskLevel) {
				continue
			}
			acct := normalizeAccount(cmd.User)
			if acct != "" && !builtinAccounts[acct] {
				unix, tstr := parseEventUnixInLoc(cmd.Time, c.loc)
				add(model.IndicatorAccount, "跨主机可疑账号", acct, c, cmd.RiskLevel, unix, tstr,
					model.DimCmdHistory, fmt.Sprintf("可疑命令：%s", truncateText(cmd.Command, 120)))
			}
		}

		// 5. 跨主机相同规则命中/恶意家族。
		for _, rh := range c.res.RuleHits {
			if !isCaseRisk(rh.RiskLevel) {
				continue
			}
			val := strings.TrimSpace(rh.Family)
			if val == "" {
				val = strings.TrimSpace(rh.Rule)
			}
			if val != "" {
				add(model.IndicatorRuleFamily, "跨主机相同恶意规则/家族", val, c, rh.RiskLevel, 0, "",
					model.DimRules, fmt.Sprintf("规则=%s 文件=%s", rh.Rule, rh.Path))
			}
		}

		// 6. 跨主机内存马特征。
		for _, ms := range c.res.MemShell {
			if !isCaseRisk(ms.RiskLevel) {
				continue
			}
			for _, hit := range ms.Hits {
				hit = strings.TrimSpace(hit)
				if hit != "" {
					add(model.IndicatorMemShell, "跨主机内存马特征", hit, c, ms.RiskLevel, 0, "",
						model.DimMemShell, fmt.Sprintf("进程 %s(PID=%d) %s", ms.Name, ms.PID, ms.Exe))
				}
			}
		}

		// 7. 跨主机可疑域名（DNS 缓存）。
		for _, nr := range c.res.NetRecon {
			if !isCaseRisk(nr.RiskLevel) || !strings.EqualFold(nr.Kind, "DNS") {
				continue
			}
			dom := strings.ToLower(strings.TrimSpace(nr.Value))
			if dom != "" {
				add(model.IndicatorDomain, "跨主机可疑域名", dom, c, nr.RiskLevel, 0, "",
					model.DimNetRecon, fmt.Sprintf("DNS 记录：%s（%s）", dom, nr.Detail))
			}
		}
	}

	var out []model.SharedIndicator
	for _, acc := range accums {
		if len(acc.hosts) < 2 {
			continue
		}
		var hIDs, hNames []string
		for _, id := range sortedMapKeys(acc.hosts) {
			hIDs = append(hIDs, id)
			hNames = append(hNames, acc.hosts[id])
		}
		risk := acc.risk
		// 跨主机密码喷洒或跨主机相同高危哈希/C2 自动保持至少 Medium/High。
		if acc.kind == model.IndicatorPasswordSpray && len(hIDs) >= 2 && riskRank(risk) < riskRank(model.RiskHigh) {
			if acc.count >= 3 || len(hIDs) >= 3 {
				risk = model.RiskHigh
			} else {
				risk = model.RiskMedium
			}
		}
		detail := fmt.Sprintf("在 %d 台主机（%s）中共出现 %d 次", len(hIDs), strings.Join(hNames, "、"), acc.count)
		if acc.firstTime != "" && acc.lastTime != "" && acc.firstTime != acc.lastTime {
			detail += fmt.Sprintf("，时间跨度 %s ~ %s", acc.firstTime, acc.lastTime)
		}
		out = append(out, model.SharedIndicator{
			Kind:      acc.kind,
			KindLabel: acc.kindLabel,
			Value:     acc.value,
			HostIDs:   hIDs,
			Hostnames: hNames,
			RiskLevel: risk,
			Count:     acc.count,
			FirstTime: acc.firstTime,
			LastTime:  acc.lastTime,
			Detail:    detail,
			Evidence:  acc.evidence,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if riskRank(out[i].RiskLevel) != riskRank(out[j].RiskLevel) {
			return riskRank(out[i].RiskLevel) > riskRank(out[j].RiskLevel)
		}
		if len(out[i].HostIDs) != len(out[j].HostIDs) {
			return len(out[i].HostIDs) > len(out[j].HostIDs)
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Value < out[j].Value
	})
	return out
}

func assignHostRoles(ctxs []*hostContext, edges []model.LateralEdge) {
	extIn := make(map[string]int)
	hostIn := make(map[string]int)
	hostOut := make(map[string]int)
	for _, e := range edges {
		if e.FromExternal {
			extIn[e.ToID]++
		} else {
			hostOut[e.FromID]++
			hostIn[e.ToID]++
		}
	}
	for _, c := range ctxs {
		id := c.host.ID
		var reasons []string
		switch {
		case hostOut[id] > 0 && hostIn[id] == 0:
			c.host.Role = model.CaseRoleEntry
			if extIn[id] > 0 {
				reasons = append(reasons, fmt.Sprintf("存在 %d 条外部攻击入站边，且向 %d 台内网主机发起横向移动", extIn[id], hostOut[id]))
			} else {
				reasons = append(reasons, fmt.Sprintf("作为横向起点向 %d 台内网主机发起横向移动", hostOut[id]))
			}
		case hostOut[id] > 0 && hostIn[id] > 0:
			c.host.Role = model.CaseRolePivot
			reasons = append(reasons, fmt.Sprintf("既承接 %d 条内网入站横向边，又向 %d 台主机发起出站横向移动", hostIn[id], hostOut[id]))
		case hostIn[id] > 0:
			c.host.Role = model.CaseRoleTarget
			reasons = append(reasons, fmt.Sprintf("存在 %d 条来自内网主机的横向入站边", hostIn[id]))
		case extIn[id] > 0:
			c.host.Role = model.CaseRoleEntry
			reasons = append(reasons, fmt.Sprintf("存在 %d 条外部攻击入站边（尚未发现内网出站横向）", extIn[id]))
		default:
			c.host.Role = model.CaseRoleIsolated
		}
		c.host.RoleLabel = caseRoleLabel(c.host.Role)
		c.host.RoleReasons = reasons
	}
}

func caseRoleLabel(role string) string {
	switch role {
	case model.CaseRoleEntry:
		return "入口候选"
	case model.CaseRolePivot:
		return "跳板节点"
	case model.CaseRoleTarget:
		return "横向目标"
	default:
		return "独立节点"
	}
}

func buildLateralChains(hosts []model.CaseHost, edges []model.LateralEdge) []model.LateralChain {
	if len(edges) == 0 {
		return []model.LateralChain{}
	}
	labelByID := make(map[string]string, len(hosts))
	for _, h := range hosts {
		labelByID[h.ID] = h.Hostname
	}
	adj := make(map[string][]int)
	inDeg := make(map[string]int)
	nodes := make(map[string]bool)
	for i, e := range edges {
		adj[e.FromID] = append(adj[e.FromID], i)
		inDeg[e.ToID]++
		nodes[e.FromID] = true
		nodes[e.ToID] = true
		if e.FromExternal {
			labelByID[e.FromID] = e.FromLabel
		}
	}

	var roots []string
	for id := range nodes {
		if inDeg[id] == 0 {
			roots = append(roots, id)
		}
	}
	sort.Strings(roots)
	if len(roots) == 0 {
		// 全图成环时的兜底：按节点 ID 排序展开。
		for id := range nodes {
			roots = append(roots, id)
		}
		sort.Strings(roots)
	}

	type rawChain struct {
		nodeIDs  []string
		edgeIDs  []string
		evidCnt  int
		intHops  int
		allEvid  bool
		maxRisk  model.RiskLevel
		techs    []string
		hasCycle bool
	}
	var raw []rawChain
	seenSig := make(map[string]bool)

	const (
		maxLateralChainCandidates = 500
		maxLateralChainDepth      = 16
	)

	// 按置信度与风险优先排序出边，确保达到候选上限前优先探索高价值路径。
	for id := range adj {
		sort.Slice(adj[id], func(i, j int) bool {
			a, b := edges[adj[id][i]], edges[adj[id][j]]
			if (a.Confidence == model.PathEvidenced) != (b.Confidence == model.PathEvidenced) {
				return a.Confidence == model.PathEvidenced
			}
			if riskRank(a.RiskLevel) != riskRank(b.RiskLevel) {
				return riskRank(a.RiskLevel) > riskRank(b.RiskLevel)
			}
			return a.ID < b.ID
		})
	}

	var dfs func(cur string, visited map[string]bool, pathNodes []string, pathEdges []int)
	dfs = func(cur string, visited map[string]bool, pathNodes []string, pathEdges []int) {
		if len(raw) >= maxLateralChainCandidates {
			return
		}
		nexts := adj[cur]
		extended := false
		if len(pathEdges) < maxLateralChainDepth {
			var prevStart int64
			if len(pathEdges) > 0 {
				prevStart = edges[pathEdges[len(pathEdges)-1]].FirstUnix
			}
			skewSec := int64(clockSkewAlertThreshold.Seconds())
			for _, ei := range nexts {
				if len(raw) >= maxLateralChainCandidates {
					return
				}
				e := edges[ei]
				if visited[e.ToID] {
					continue
				}
				nextEnd := e.LastUnix
				if nextEnd == 0 {
					nextEnd = e.FirstUnix
				}
				if prevStart > 0 && nextEnd > 0 && nextEnd < prevStart-skewSec {
					continue
				}
				extended = true
				visited[e.ToID] = true
				dfs(e.ToID, visited, append(pathNodes, e.ToID), append(pathEdges, ei))
				delete(visited, e.ToID)
			}
		}
		if !extended && len(pathEdges) > 0 {
			var intHops, evidCnt int
			allEvid := true
			maxR := model.RiskLow
			var eIDs, techs []string
			for _, ei := range pathEdges {
				e := edges[ei]
				eIDs = append(eIDs, e.ID)
				techs = append(techs, e.Technique)
				if !e.FromExternal {
					intHops++
				}
				if e.Confidence == model.PathEvidenced {
					evidCnt++
				} else {
					allEvid = false
				}
				if riskRank(e.RiskLevel) > riskRank(maxR) {
					maxR = e.RiskLevel
				}
			}
			// 至少包含 1 跳内网主机间横向，或至少 2 条边。
			if intHops == 0 && len(pathEdges) < 2 {
				return
			}
			sig := strings.Join(pathNodes, "->")
			if seenSig[sig] {
				return
			}
			seenSig[sig] = true
			raw = append(raw, rawChain{
				nodeIDs: append([]string(nil), pathNodes...),
				edgeIDs: eIDs,
				evidCnt: evidCnt,
				intHops: intHops,
				allEvid: allEvid,
				maxRisk: maxR,
				techs:   techs,
			})
		}
	}

	for _, r := range roots {
		visited := map[string]bool{r: true}
		dfs(r, visited, []string{r}, nil)
	}

	sort.Slice(raw, func(i, j int) bool {
		if raw[i].intHops != raw[j].intHops {
			return raw[i].intHops > raw[j].intHops
		}
		if raw[i].evidCnt != raw[j].evidCnt {
			return raw[i].evidCnt > raw[j].evidCnt
		}
		if riskRank(raw[i].maxRisk) != riskRank(raw[j].maxRisk) {
			return riskRank(raw[i].maxRisk) > riskRank(raw[j].maxRisk)
		}
		return strings.Join(raw[i].nodeIDs, "->") < strings.Join(raw[j].nodeIDs, "->")
	})

	if len(raw) > maxLateralChains {
		raw = raw[:maxLateralChains]
	}

	chains := make([]model.LateralChain, 0, len(raw))
	for i, rc := range raw {
		labels := make([]string, 0, len(rc.nodeIDs))
		for _, id := range rc.nodeIDs {
			if lbl, ok := labelByID[id]; ok && lbl != "" {
				labels = append(labels, lbl)
			} else {
				labels = append(labels, id)
			}
		}
		conf := model.PathInferred
		if rc.allEvid {
			conf = model.PathEvidenced
		}
		chains = append(chains, model.LateralChain{
			ID:         fmt.Sprintf("C%d", i+1),
			NodeIDs:    rc.nodeIDs,
			NodeLabels: labels,
			EdgeIDs:    rc.edgeIDs,
			Confidence: conf,
			RiskLevel:  rc.maxRisk,
			Summary:    strings.Join(labels, " → ") + "（" + strings.Join(rc.techs, " / ") + "）",
		})
	}
	return chains
}

func buildCaseTimeline(ctxs []*hostContext, edges []model.LateralEdge, indicators []model.SharedIndicator, maxItems int) (timed []model.CaseTimelineEvent, untimed []model.CaseTimelineEvent, truncated int) {
	// 预先构建按主机索引的关联标签查找表。
	type tagRule struct {
		needle string
		tag    string
	}
	hostRules := make(map[string][]tagRule)
	addRule := func(hostID, needle, tag string) {
		needle = strings.ToLower(strings.TrimSpace(needle))
		if hostID == "" || needle == "" {
			return
		}
		hostRules[hostID] = append(hostRules[hostID], tagRule{needle: needle, tag: tag})
	}
	for _, e := range edges {
		tag := "横向:" + e.ID
		if !e.FromExternal {
			if e.TargetIP != "" {
				addRule(e.FromID, e.TargetIP, tag)
			}
			addRule(e.FromID, e.ToLabel, tag)
		}
		if e.SourceIP != "" {
			addRule(e.ToID, e.SourceIP, tag)
		}
		if e.Account != "" {
			addRule(e.ToID, e.Account, tag)
		}
	}
	for _, ind := range indicators {
		shortVal := ind.Value
		if len(shortVal) > 16 {
			shortVal = shortVal[:16] + "…"
		}
		tag := ind.KindLabel + ":" + shortVal
		for _, hid := range ind.HostIDs {
			addRule(hid, ind.Value, tag)
		}
	}

	tagFor := func(hostID, summary, detail string) []string {
		rules := hostRules[hostID]
		if len(rules) == 0 {
			return nil
		}
		hay := strings.ToLower(summary + " " + detail)
		seen := make(map[string]bool)
		var tags []string
		for _, r := range rules {
			if strings.Contains(hay, r.needle) && !seen[r.tag] {
				seen[r.tag] = true
				tags = append(tags, r.tag)
			}
		}
		sort.Strings(tags)
		return tags
	}

	for _, c := range ctxs {
		hostTL := c.res.Timeline
		if len(hostTL) == 0 {
			hostTL = BuildTimeline(&c.res)
		}
		evSeen := make(map[string]bool)
		push := func(ev model.CaseTimelineEvent) {
			sig := strconv.FormatInt(ev.Unix, 10) + "|" + ev.Time + "|" + ev.Kind + "|" + ev.Summary + "|" + ev.Detail
			if evSeen[sig] {
				return
			}
			evSeen[sig] = true
			ev.CorrelationTags = tagFor(ev.HostID, ev.Summary, ev.Detail)
			if ev.Unix > 0 {
				timed = append(timed, ev)
			} else {
				untimed = append(untimed, ev)
			}
		}
		for _, ev := range hostTL {
			unix := ev.Unix
			tstr := ev.Time
			if unix <= 0 && tstr != "" {
				unix, tstr = parseEventUnixInLoc(tstr, c.loc)
			} else if unix > 0 {
				tstr = time.Unix(unix, 0).UTC().Format("2006-01-02 15:04:05")
			}
			push(model.CaseTimelineEvent{
				Time:      tstr,
				Unix:      unix,
				HostID:    c.host.ID,
				Hostname:  c.host.Hostname,
				Kind:      ev.Kind,
				Summary:   ev.Summary,
				Detail:    ev.Detail,
				RiskLevel: ev.RiskLevel,
			})
		}
		// 补充带时间戳的高危/可疑命令历史（单机 Timeline 未包含 CmdHistory）。
		for _, cmd := range c.res.CmdHistory {
			if !isCaseRisk(cmd.RiskLevel) {
				continue
			}
			unix, tstr := parseEventUnixInLoc(cmd.Time, c.loc)
			if unix <= 0 {
				continue
			}
			push(model.CaseTimelineEvent{
				Time:      tstr,
				Unix:      unix,
				HostID:    c.host.ID,
				Hostname:  c.host.Hostname,
				Kind:      "命令历史",
				Summary:   cmd.User,
				Detail:    cmd.Command,
				RiskLevel: cmd.RiskLevel,
			})
		}
	}

	sort.SliceStable(timed, func(i, j int) bool {
		if timed[i].Unix != timed[j].Unix {
			return timed[i].Unix < timed[j].Unix
		}
		if timed[i].HostID != timed[j].HostID {
			return timed[i].HostID < timed[j].HostID
		}
		return timed[i].Kind < timed[j].Kind
	})
	if len(timed) > maxItems {
		truncated = len(timed) - maxItems
		timed = timed[truncated:]
	}
	return timed, untimed, truncated
}

func buildCaseSummary(c *model.CaseCorrelation) model.CaseSummary {
	s := model.CaseSummary{
		HostCount:            len(c.Hosts),
		LoadErrorCount:       len(c.LoadIssues),
		LateralEdgeCount:     len(c.LateralEdges),
		LateralChainCount:    len(c.LateralChains),
		SharedIndicatorCount: len(c.SharedIndicators),
		UnscannedPeerCount:   len(c.UnscannedPeers),
		TimelineCount:        len(c.Timeline),
		UntimedTimelineCount: len(c.UntimedTimeline),
		GapCount:             len(c.Gaps),
	}
	for _, h := range c.Hosts {
		s.TotalHigh += h.HighCount
		s.TotalMedium += h.MediumCount
		s.TotalLow += h.LowCount
	}
	for _, e := range c.LateralEdges {
		if e.Confidence == model.PathEvidenced {
			s.EvidencedEdgeCount++
		}
	}
	for _, ind := range c.SharedIndicators {
		if ind.Kind == model.IndicatorPasswordSpray {
			s.PasswordSprayCount++
		}
	}
	if len(c.Timeline) > 0 {
		s.WindowStart = c.Timeline[0].Time
		s.WindowEnd = c.Timeline[len(c.Timeline)-1].Time
	}

	var parts []string
	parts = append(parts, fmt.Sprintf("共关联 %d 台主机（累计高危 %d 项、可疑 %d 项）", s.HostCount, s.TotalHigh, s.TotalMedium))
	if s.LateralEdgeCount > 0 {
		parts = append(parts, fmt.Sprintf("识别 %d 条跨主机/入口横向边（有证据 %d 条）及 %d 条多跳攻击路径", s.LateralEdgeCount, s.EvidencedEdgeCount, s.LateralChainCount))
	} else {
		parts = append(parts, "未发现跨主机横向移动边")
	}
	if s.SharedIndicatorCount > 0 {
		parts = append(parts, fmt.Sprintf("发现 %d 项跨主机共享指标", s.SharedIndicatorCount))
		if s.PasswordSprayCount > 0 {
			parts = append(parts, fmt.Sprintf("其中含 %d 处跨主机密码喷洒/撞库", s.PasswordSprayCount))
		}
	}
	if s.UnscannedPeerCount > 0 {
		parts = append(parts, fmt.Sprintf("发现 %d 台未纳入扫描的可疑内网对端主机", s.UnscannedPeerCount))
	}
	if s.GapCount > 0 {
		parts = append(parts, fmt.Sprintf("存在 %d 处输入或采集盲区提示（盲区不等于安全）", s.GapCount))
	}
	s.Narrative = strings.Join(parts, "；") + "。"
	return s
}

func maxRisk(a, b model.RiskLevel) model.RiskLevel {
	if riskRank(a) >= riskRank(b) {
		return a
	}
	return b
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func firstIP(ips []string) string {
	if len(ips) > 0 {
		return ips[0]
	}
	return ""
}

func truncateText(s string, maxRunes int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= maxRunes {
		return string(r)
	}
	return string(r[:maxRunes-1]) + "…"
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedMapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
