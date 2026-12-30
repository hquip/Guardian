package model

// 跨主机案件角色常量。
const (
	CaseRoleEntry    = "entry"    // 入口候选（存在外部攻击入站或首个横向起点）
	CaseRolePivot    = "pivot"    // 跳板节点（既有入站又有出站横向移动）
	CaseRoleTarget   = "target"   // 横向目标（仅存在入站横向移动）
	CaseRoleIsolated = "isolated" // 独立节点（未见跨主机横向边）
)

// 跨主机共享指标类型常量。
const (
	IndicatorPasswordSpray = "password_spray"
	IndicatorAttackerIP    = "attacker_ip"
	IndicatorC2IP          = "c2_ip"
	IndicatorFileHash      = "file_hash"
	IndicatorAccount       = "account"
	IndicatorRuleFamily    = "rule_family"
	IndicatorMemShell      = "memshell"
	IndicatorDomain        = "domain"
)

// CaseCorrelation 多主机关联分析结果：汇总多台主机的已保存 ScanResult，
// 构建案件级统一时间线、跨主机横向移动路径、共享指标与采集盲区清单。
type CaseCorrelation struct {
	GeneratedAt      string              `json:"generatedAt"`
	ToolVersion      string              `json:"toolVersion,omitempty"`
	WindowHours      int                 `json:"windowHours"`
	Hosts            []CaseHost          `json:"hosts"`
	LoadIssues       []CaseLoadIssue     `json:"loadIssues,omitempty"`
	LateralEdges     []LateralEdge       `json:"lateralEdges"`
	LateralChains    []LateralChain      `json:"lateralChains"`
	SharedIndicators []SharedIndicator   `json:"sharedIndicators"`
	UnscannedPeers   []UnscannedPeer     `json:"unscannedPeers,omitempty"`
	Timeline         []CaseTimelineEvent `json:"timeline"`
	UntimedTimeline  []CaseTimelineEvent `json:"untimedTimeline,omitempty"`
	Gaps             []CaseGap           `json:"gaps,omitempty"`
	Summary          CaseSummary         `json:"summary"`
}

// CaseHost 纳入案件关联的单台主机摘要。
type CaseHost struct {
	ID            string           `json:"id"`
	Hostname      string           `json:"hostname"`
	SourceFile    string           `json:"sourceFile"`
	OS            string           `json:"os"`
	Platform      string           `json:"platform"`
	PlatformVer   string           `json:"platformVer,omitempty"`
	KernelArch    string           `json:"kernelArch,omitempty"`
	ScanTime      string           `json:"scanTime,omitempty"`
	ToolVersion   string           `json:"toolVersion,omitempty"`
	LocalIPs      []string         `json:"localIPs,omitempty"`
	HighCount     int              `json:"highCount"`
	MediumCount   int              `json:"mediumCount"`
	LowCount      int              `json:"lowCount"`
	TimelineCount int              `json:"timelineCount"`
	Role          string           `json:"role"`
	RoleLabel     string           `json:"roleLabel"`
	RoleReasons   []string         `json:"roleReasons,omitempty"`
	Coverage      CaseHostCoverage `json:"coverage"`
}

// CaseHostCoverage 单台主机在关联时的覆盖完整度摘要，防止「缺日志/未读」被误读为「无横向」。
type CaseHostCoverage struct {
	SkippedDims       []string `json:"skippedDims,omitempty"`
	TimeoutCount      int      `json:"timeoutCount,omitempty"`
	UnsupportedCount  int      `json:"unsupportedCount,omitempty"`
	IncompleteSources int      `json:"incompleteSources,omitempty"`
	RuntimeScope      string   `json:"runtimeScope,omitempty"`
	RuntimeWarning    string   `json:"runtimeWarning,omitempty"`
}

// CaseLoadIssue 加载某份扫描结果文件时遇到的读取/格式问题（绝不静默丢弃）。
type CaseLoadIssue struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// CaseEvidence 跨主机边或共享指标的一条具体取证证据。
type CaseEvidence struct {
	HostID   string `json:"hostId,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	Source   string `json:"source"`
	Detail   string `json:"detail"`
	Time     string `json:"time,omitempty"`
}

// LateralEdge 一条从外部攻击源或已扫描主机指向另一台已扫描主机的横向移动/入侵边。
type LateralEdge struct {
	ID           string         `json:"id"`
	FromID       string         `json:"fromId"`
	FromLabel    string         `json:"fromLabel"`
	FromExternal bool           `json:"fromExternal,omitempty"`
	ToID         string         `json:"toId"`
	ToLabel      string         `json:"toLabel"`
	Technique    string         `json:"technique"`
	Confidence   string         `json:"confidence"` // PathEvidenced / PathInferred
	RiskLevel    RiskLevel      `json:"riskLevel"`
	Account      string         `json:"account,omitempty"`
	SourceIP     string         `json:"sourceIP,omitempty"`
	TargetIP     string         `json:"targetIP,omitempty"`
	Port         uint32         `json:"port,omitempty"`
	FirstTime    string         `json:"firstTime,omitempty"`
	LastTime     string         `json:"lastTime,omitempty"`
	FirstUnix    int64          `json:"firstUnix,omitempty"`
	LastUnix     int64          `json:"lastUnix,omitempty"`
	Reason       string         `json:"reason"`
	Evidence     []CaseEvidence `json:"evidence"`
}

// LateralChain 串联起的多跳跨主机攻击/横向移动路径。
type LateralChain struct {
	ID         string    `json:"id"`
	NodeIDs    []string  `json:"nodeIds"`
	NodeLabels []string  `json:"nodeLabels"`
	EdgeIDs    []string  `json:"edgeIds"`
	Confidence string    `json:"confidence"`
	RiskLevel  RiskLevel `json:"riskLevel"`
	Summary    string    `json:"summary"`
}

// SharedIndicator 在多台主机间共同出现的可疑指标（攻击源 IP、C2、哈希、账号、家族、密码喷洒等）。
type SharedIndicator struct {
	Kind      string         `json:"kind"`
	KindLabel string         `json:"kindLabel"`
	Value     string         `json:"value"`
	HostIDs   []string       `json:"hostIds"`
	Hostnames []string       `json:"hostnames"`
	RiskLevel RiskLevel      `json:"riskLevel"`
	Count     int            `json:"count"`
	FirstTime string         `json:"firstTime,omitempty"`
	LastTime  string         `json:"lastTime,omitempty"`
	Detail    string         `json:"detail"`
	Evidence  []CaseEvidence `json:"evidence"`
}

// UnscannedPeer 在已扫描主机的横向连接/登录/命令中出现、但未纳入本次扫描的内网对端主机。
type UnscannedPeer struct {
	IP                string    `json:"ip"`
	Ports             []uint32  `json:"ports,omitempty"`
	Protocols         []string  `json:"protocols,omitempty"`
	SeenFromHostIDs   []string  `json:"seenFromHostIds"`
	SeenFromHostnames []string  `json:"seenFromHostnames"`
	Direction         string    `json:"direction"` // outbound / inbound / both
	RiskLevel         RiskLevel `json:"riskLevel"`
	Reason            string    `json:"reason"`
}

// CaseTimelineEvent 案件级统一攻击时间线上的单条事件（带归属主机与跨主机关联标签）。
type CaseTimelineEvent struct {
	Time            string    `json:"time"`
	Unix            int64     `json:"unix"`
	HostID          string    `json:"hostId"`
	Hostname        string    `json:"hostname"`
	Kind            string    `json:"kind"`
	Summary         string    `json:"summary"`
	Detail          string    `json:"detail"`
	RiskLevel       RiskLevel `json:"riskLevel"`
	CorrelationTags []string  `json:"correlationTags,omitempty"`
}

// CaseGap 案件级盲区或可信度提示（输入失败、主机缺日志/超时/容器视野、IP 冲突、时钟偏差等）。
type CaseGap struct {
	Scope    string `json:"scope"` // input / host_coverage / unscanned_peer / clock_skew / ip_ambiguity / duplicate_host
	HostID   string `json:"hostId,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	Reason   string `json:"reason"`
	Impact   string `json:"impact"`
}

// CaseSummary 多主机关联结果的顶层统计与研判摘要。
type CaseSummary struct {
	HostCount            int    `json:"hostCount"`
	LoadErrorCount       int    `json:"loadErrorCount"`
	TotalHigh            int    `json:"totalHigh"`
	TotalMedium          int    `json:"totalMedium"`
	TotalLow             int    `json:"totalLow"`
	LateralEdgeCount     int    `json:"lateralEdgeCount"`
	EvidencedEdgeCount   int    `json:"evidencedEdgeCount"`
	LateralChainCount    int    `json:"lateralChainCount"`
	SharedIndicatorCount int    `json:"sharedIndicatorCount"`
	PasswordSprayCount   int    `json:"passwordSprayCount"`
	UnscannedPeerCount   int    `json:"unscannedPeerCount"`
	TimelineCount        int    `json:"timelineCount"`
	UntimedTimelineCount int    `json:"untimedTimelineCount"`
	GapCount             int    `json:"gapCount"`
	WindowStart          string `json:"windowStart,omitempty"`
	WindowEnd            string `json:"windowEnd,omitempty"`
	Narrative            string `json:"narrative"`
}
