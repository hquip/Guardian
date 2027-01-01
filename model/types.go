// Package model 定义取证采集的结果及其覆盖情况。
package model

import (
	"net/netip"
	"strings"
	"time"
)

// RiskLevel 风险等级（前端按它着色）。
type RiskLevel string

const (
	RiskInfo   RiskLevel = "info"
	RiskLow    RiskLevel = "low"
	RiskMedium RiskLevel = "medium"
	RiskHigh   RiskLevel = "high"
)

// ProcessInfo 单个进程的采集结果。
type ProcessInfo struct {
	PID         int32     `json:"pid"`
	PPID        int32     `json:"ppid"`
	Name        string    `json:"name"`
	Exe         string    `json:"exe"`
	Cmdline     string    `json:"cmdline"`
	Cwd         string    `json:"cwd,omitempty"`
	Username    string    `json:"username"`
	CPUPercent  float64   `json:"cpuPercent"`
	MemPercent  float32   `json:"memPercent"`
	CreateTime  int64     `json:"createTime"`
	SHA256      string    `json:"sha256"`
	RiskLevel   RiskLevel `json:"riskLevel"`
	RiskScore   int       `json:"riskScore"`
	RiskReasons []string  `json:"riskReasons"`
}

// Connection 单条网络连接的采集结果。
type Connection struct {
	Proto       string    `json:"proto"`
	LocalAddr   string    `json:"localAddr"`
	LocalPort   uint32    `json:"localPort"`
	RemoteAddr  string    `json:"remoteAddr"`
	RemotePort  uint32    `json:"remotePort"`
	Status      string    `json:"status"`
	PID         int32     `json:"pid"`
	ProcessName string    `json:"processName"`
	RiskLevel   RiskLevel `json:"riskLevel"`
	RiskScore   int       `json:"riskScore"`
	RiskReasons []string  `json:"riskReasons"`
}

// PersistenceItem 单个自启/持久化项的采集结果。
type PersistenceItem struct {
	Category    string    `json:"category"`
	Name        string    `json:"name"`
	Command     string    `json:"command"`
	Location    string    `json:"location"`
	ModUnix     int64     `json:"modUnix,omitempty"`
	User        string    `json:"user"`
	RiskLevel   RiskLevel `json:"riskLevel"`
	RiskScore   int       `json:"riskScore"`
	RiskReasons []string  `json:"riskReasons"`
}

// AccountItem 单个本地账号的采集结果（账号安全排查）：
// 影子/克隆账号、空口令、隐藏字符用户名、系统账号可登录、sudo 提权、SSH 免密公钥等。
type AccountItem struct {
	Username     string    `json:"username"`
	SID          string    `json:"sid,omitempty"`
	UID          int       `json:"uid"`
	GID          int       `json:"gid"`
	Shell        string    `json:"shell"`
	HomeDir      string    `json:"homeDir"`
	Groups       string    `json:"groups"`       // 所属用户组（含主组），逗号分隔
	PasswdStatus string    `json:"passwdStatus"` // 口令状态：已设密码 / 空口令 / 已锁定 / 无记录 / 未知
	Sudo         string    `json:"sudo"`         // sudo 提权摘要，空串表示无
	SSHKeys      int       `json:"sshKeys"`      // authorized_keys 中的免密登录公钥条数
	SSHKeyInfo   string    `json:"sshKeyInfo"`   // 公钥摘要（类型 + 注释）
	LastChange   string    `json:"lastChange"`   // home 目录变更时间（近似账号创建/活动时间）
	RiskLevel    RiskLevel `json:"riskLevel"`
	RiskScore    int       `json:"riskScore"`
	RiskReasons  []string  `json:"riskReasons"`
}

// EventLogItem 单条 Windows 事件日志的研判结果（日志审计）：
// 日志清除、账户增删、提权组变更、登录爆破、特权登录、计划任务、服务安装、可疑进程等。
type EventLogItem struct {
	Time               string                `json:"time"`
	Channel            string                `json:"channel"` // Security / System
	EventID            int                   `json:"eventId"`
	Category           string                `json:"category"` // 事件中文含义
	Detail             string                `json:"detail"`   // 事件消息摘要
	RiskLevel          RiskLevel             `json:"riskLevel"`
	RiskScore          int                   `json:"riskScore"`
	RiskReasons        []string              `json:"riskReasons"`
	LoginFailures      []LoginFailure        `json:"-"`
	WinFailures        []time.Time           `json:"-"`
	SigmaRule          *SigmaRuleInfo        `json:"sigmaRule,omitempty"`
	WindowsEvidence    *WindowsEventEvidence `json:"-"`
	matchHiddenCommand func(string) bool
}

// WindowsEventEvidence holds correlation fields that must not be serialized as raw event data.
type WindowsEventEvidence struct {
	PID, ParentPID             int32
	ProcessGUID, ParentGUID    string
	Image, Command, ScriptPath string
	ParentImage                string
	Script                     string
	User, Domain, SID          string
	LogonID                    string
	Endpoint, Object           string
	Port                       uint16
}

type SigmaRuleInfo struct {
	ID     string   `json:"id,omitempty"`
	Title  string   `json:"title"`
	Level  string   `json:"level,omitempty"`
	Tags   []string `json:"tags,omitempty"`
	Source string   `json:"source"`
}

// LoginIdentity identifies the source and account in a login event.
type LoginIdentity struct {
	IP   netip.Addr
	User string
}

// LoginFailure describes a burst of failed logins for in-memory correlation.
type LoginFailure struct {
	Identity               LoginIdentity
	First, Qualified, Last time.Time
}

// SetHiddenCommandMatcher installs a matcher without retaining the raw command in the report.
func (e *EventLogItem) SetHiddenCommandMatcher(match func(string) bool) {
	e.matchHiddenCommand = match
}

// HiddenCommandContains reports a match without exposing the redacted audit command.
func (e EventLogItem) HiddenCommandContains(indicator string) bool {
	return e.matchHiddenCommand != nil && indicator != "" && e.matchHiddenCommand(strings.ToLower(indicator))
}

// FileTimelineItem 最近创建/修改的可疑「落地」文件（文件时间线取证）。
// 攻击者上传 Webshell、释放挖矿/后门载荷、替换系统二进制都会在文件系统留下近期时间戳，
// 对应应急 SOP 的 find -mtime/-mmin 全盘排查最近文件（过滤 php/sh/so/exe 等后缀）。
type FileTimelineItem struct {
	Path    string `json:"path"`
	Name    string `json:"name"`
	Dir     string `json:"dir"`
	Ext     string `json:"ext"`
	Size    int64  `json:"size"`
	Owner   string `json:"owner"`   // 属主（Linux 提供 root/uid=N，其它平台可能为空）
	ModTime string `json:"modTime"` // 修改时间（精确到秒）
	ModUnix int64  `json:"modUnix"` // 修改时间 Unix 秒（排序/机读用）
	Age     string `json:"age"`     // 距今多久（如 "3 小时前"）
	SHA256  string `json:"sha256"`  // 小文件哈希（便于 IOC 比对），大文件为空
	// Timestomp 置位表示检出时间戳篡改迹象（ATT&CK T1070.006）：此时 ModTime / Age 不可信，
	// 展示与时间线排序都应改用 TrustTime。判据见 timestompSignals。
	Timestomp   bool      `json:"timestomp"`
	TrustTime   string    `json:"trustTime"`   // 相对可信的时间戳（Linux inode ctime / Windows 创建时间）
	TrustUnix   int64     `json:"trustUnix"`   // 同上，Unix 秒
	TrustSource string    `json:"trustSource"` // TrustTime 的来源说明，如 "inode 变更时间(ctime)"
	RiskLevel   RiskLevel `json:"riskLevel"`
	RiskScore   int       `json:"riskScore"`
	RiskReasons []string  `json:"riskReasons"`

	evidenceScore int
}

// EvidenceScore 返回未写入报告的文件取证排序分数。
func (f FileTimelineItem) EvidenceScore() int { return f.evidenceScore }

// SetEvidenceScore 设置文件取证排序分数。
func (f *FileTimelineItem) SetEvidenceScore(score int) { f.evidenceScore = score }

// WebLogItem Web 访问日志(access.log)分析出的一个可疑来源/行为：扫描器探测、目录爆破、
// 对 Webshell/敏感路径的访问、SQL 注入 / 路径穿越特征等。按来源 IP 聚合。
// 对应应急 SOP 第 2-3 步：查 web 日志、grep webshell 访问记录、统计高频请求 IP。
type WebLogItem struct {
	Source          string    `json:"source"`     // 日志文件
	ClientIP        string    `json:"clientIP"`   // 来源 IP
	Hits            int       `json:"hits"`       // 该 IP 总请求数
	Bad4xx          int       `json:"bad4xx"`     // 4xx 响应数（探测/爆破指标）
	Paths           int       `json:"paths"`      // 独立请求路径数（目录扫描指标）
	UserAgent       string    `json:"userAgent"`  // 代表性 User-Agent
	SamplePath      string    `json:"samplePath"` // 代表性可疑请求
	SampleTime      string    `json:"sampleTime,omitempty"`
	SampleSource    string    `json:"sampleSource,omitempty"`
	IISRequestTimes []int64   `json:"-"`
	LastTime        string    `json:"lastTime"` // 最近一次请求时间
	RiskLevel       RiskLevel `json:"riskLevel"`
	RiskScore       int       `json:"riskScore"`
	RiskReasons     []string  `json:"riskReasons"`
}

// TimelineEvent 统一攻击时间线上的一个事件：把文件落地、Web 攻击、日志事件、账号活动、
// 可疑进程启动等不同来源带时间戳的痕迹聚合到同一时间轴，按时间排序还原攻击链
// （对应应急 SOP 开头"弱口令→上传 shell→提权→建后门"的事件时间线复原）。
type TimelineEvent struct {
	Time      string    `json:"time"`
	Unix      int64     `json:"unix"`
	Kind      string    `json:"kind"`    // 文件落地 / Web攻击 / 日志事件 / 账号 / 进程
	Summary   string    `json:"summary"` // 对象（文件名 / IP / 账号 / 进程名…）
	Detail    string    `json:"detail"`  // 详情（路径 / 请求 / 原因…）
	RiskLevel RiskLevel `json:"riskLevel"`
}

// CmdHistoryItem 命令历史里命中可疑模式的一条记录（全用户 bash/zsh/PowerShell 历史）：
// 下载执行、反弹 shell、提权后门、清除痕迹、内网横向、编码混淆等。
type CmdHistoryItem struct {
	User               string    `json:"user"`
	Shell              string    `json:"shell"`
	Command            string    `json:"command"`
	Source             string    `json:"source"`
	Time               string    `json:"time"` // 命令执行时间（bash HISTTIMEFORMAT 的 #epoch 行 / zsh 扩展历史），无则空
	RiskLevel          RiskLevel `json:"riskLevel"`
	RiskScore          int       `json:"riskScore"`
	RiskReasons        []string  `json:"riskReasons"`
	matchHiddenCommand func(string) bool
}

// SetHiddenCommandMatcher installs a matcher without retaining the raw command in the report.
func (c *CmdHistoryItem) SetHiddenCommandMatcher(match func(string) bool) {
	c.matchHiddenCommand = match
}

// HiddenCommandContains reports a match without exposing the redacted command.
func (c CmdHistoryItem) HiddenCommandContains(indicator string) bool {
	return c.matchHiddenCommand != nil && indicator != "" && c.matchHiddenCommand(strings.ToLower(indicator))
}

// IntegrityItem 系统命令完整性校验异常：关键命令(ps/ls/netstat/ss/find…)的内容/大小
// 与软件包记录不符，疑似被 Rootkit 替换植入后门。Linux 通过 rpm -V / dpkg -V 比对。
type IntegrityItem struct {
	Path        string    `json:"path"`
	Package     string    `json:"package"`
	Issue       string    `json:"issue"` // 校验标志位（rpm/dpkg 输出）
	Tool        string    `json:"tool"`
	RiskLevel   RiskLevel `json:"riskLevel"`
	RiskScore   int       `json:"riskScore"`
	RiskReasons []string  `json:"riskReasons"`
}

// RuleHitItem 轻量规则引擎命中的文件（自定义/内置规则匹配落地脚本·可执行文件）。
type RuleHitItem struct {
	Rule        string    `json:"rule"`
	Family      string    `json:"family"`
	Path        string    `json:"path"`
	Matched     string    `json:"matched"` // 命中的模式摘要
	RiskLevel   RiskLevel `json:"riskLevel"`
	RiskScore   int       `json:"riskScore"`
	RiskReasons []string  `json:"riskReasons"`
}

// RuleHit is a rule match in file or memory evidence.
type RuleHit = RuleHitItem

// MemoryAnomaly identifies a suspicious mapping or pattern in a dump.
type MemoryAnomaly struct {
	Kind        string    `json:"kind"`
	Path        string    `json:"path,omitempty"`
	Address     uint64    `json:"address"`
	RiskLevel   RiskLevel `json:"riskLevel"`
	RiskScore   int       `json:"riskScore"`
	RiskReasons []string  `json:"riskReasons"`
}

// Summary 一次扫描的统计概览。
type Summary struct {
	OTFindingCount     int `json:"otFindingCount,omitempty"`
	ProcessCount       int `json:"processCount"`
	ConnectionCount    int `json:"connectionCount"`
	PersistenceCount   int `json:"persistenceCount"`
	AccountCount       int `json:"accountCount"`
	EventLogCount      int `json:"eventLogCount"`
	FileTimelineCount  int `json:"fileTimelineCount"`
	TimestompCount     int `json:"timestompCount"` // 时间戳存在篡改迹象的文件数（这些文件的 mtime 不可信）
	WebLogCount        int `json:"webLogCount"`
	TimelineCount      int `json:"timelineCount"`
	IntrusionPathCount int `json:"intrusionPathCount"`
	CmdHistoryCount    int `json:"cmdHistoryCount"`
	IntegrityCount     int `json:"integrityCount"`
	RuleHitCount       int `json:"ruleHitCount"`
	MemoryAnomalyCount int `json:"memoryAnomalyCount,omitempty"`
	FindingCount       int `json:"findingCount,omitempty"`
	MemShellScanned    int `json:"memShellScanned"`
	MemShellCount      int `json:"memShellCount"`
	ExecArtifactCount  int `json:"execArtifactCount"`
	NetReconCount      int `json:"netReconCount"`
	SilverFoxCount     int `json:"silverFoxCount"`
	FamilyCount        int `json:"familyCount"`
	HighCount          int `json:"highCount"`
	MediumCount        int `json:"mediumCount"`
	LowCount           int `json:"lowCount"`
}

// HostInfo 被排查主机的基础信息。
type HostInfo struct {
	Hostname    string `json:"hostname"`
	OS          string `json:"os"`
	Platform    string `json:"platform"`
	PlatformVer string `json:"platformVer"`
	KernelArch  string `json:"kernelArch"`
	BootTime    int64  `json:"bootTime"`
}

// MemShellItem 中间件内存马扫描的单进程结果：被扫描的中间件进程(java/tomcat/w3wp/php 等)，
// 命中则附内存马家族特征(哥斯拉/冰蝎/Suo5/蚁剑等)。即使未命中也会列出，便于确认"已扫描"。
type MemShellItem struct {
	PID        int32     `json:"pid"`
	Name       string    `json:"name"`
	Exe        string    `json:"exe"`
	Hits       []string  `json:"hits"`
	DynClasses int       `json:"dynClasses"` // 私有/匿名内存中 CAFEBABE 计数(动态定义的类，信息量参考)
	RiskLevel  RiskLevel `json:"riskLevel"`
	Note       string    `json:"note"`
}

// ExecArtifactItem 程序执行痕迹（Prefetch / UserAssist 等），证明"某程序在某时间运行过"。
type ExecArtifactItem struct {
	Source      string    `json:"source"` // Prefetch / UserAssist
	Name        string    `json:"name"`   // 程序名/路径
	Detail      string    `json:"detail"` // 运行次数等附加信息
	Time        string    `json:"time"`   // 最近运行时间
	RiskLevel   RiskLevel `json:"riskLevel"`
	RiskReasons []string  `json:"riskReasons"`
}

// NetReconItem 网络现场快照项（DNS 缓存 / ARP 邻居 / 监听端口），用于 C2/横向上下文取证。
type NetReconItem struct {
	Kind        string    `json:"kind"` // DNS / ARP / Listen
	Value       string    `json:"value"`
	Detail      string    `json:"detail"`
	RiskLevel   RiskLevel `json:"riskLevel"`
	RiskReasons []string  `json:"riskReasons"`
}

// ScanResult 一次全量扫描的完整结果。
type ScanResult struct {
	Industrial *IndustrialInfo `json:"industrial,omitempty"`
	Host       HostInfo        `json:"host"`
	ScanTime   string          `json:"scanTime"`
	// ToolVersion 采集用的工具版本。取证产出必须能自证来源：同一台主机两次扫描结论不同时，
	// 没有版本号就分不清是主机变了还是工具的判据变了；对外交付的报告也需要这一项才站得住。
	ToolVersion     string              `json:"toolVersion"`
	DurationMs      int64               `json:"durationMs"`
	Processes       []ProcessInfo       `json:"processes"`
	Connections     []Connection        `json:"connections"`
	Persistence     []PersistenceItem   `json:"persistence"`
	EnabledProbes   []string            `json:"enabledProbes,omitempty"`
	KernelModules   []string            `json:"kernelModules,omitempty"`
	EbpfInventory   []string            `json:"ebpfInventory,omitempty"`
	Accounts        []AccountItem       `json:"accounts"`
	EventLogs       []EventLogItem      `json:"eventLogs"`
	FileTimeline    []FileTimelineItem  `json:"fileTimeline"`
	WebLogs         []WebLogItem        `json:"webLogs"`
	Timeline        []TimelineEvent     `json:"timeline"`
	IntrusionPath   *IntrusionPathGraph `json:"intrusionPath,omitempty"`
	CmdHistory      []CmdHistoryItem    `json:"cmdHistory"`
	Integrity       []IntegrityItem     `json:"integrity"`
	RuleHits        []RuleHitItem       `json:"ruleHits"`
	MemShell        []MemShellItem      `json:"memShell"`
	MemoryAnomalies []MemoryAnomaly     `json:"memoryAnomalies,omitempty"`
	Findings        []Finding           `json:"findings,omitempty"`
	ExecArtifacts   []ExecArtifactItem  `json:"execArtifacts"`
	NetRecon        []NetReconItem      `json:"netRecon"`
	Summary         Summary             `json:"summary"`
	// Coverage 本次扫描各维度的执行情况。空维度既可能是「干净」也可能是「没查」，
	// 两者在报告里长得一样而结论相反，所以每份结果都要自带这份清单。
	Coverage []CoverageItem `json:"coverage"`
	// Runtime 本次扫描所处的运行环境，以及由此决定的结果适用范围。
	//
	// 与 Coverage 是同一条原则的两个层级：那份清单回答「哪些维度没查」，这里回答
	// 更根本的一问「查的是哪台机器」。一台跑在容器里的 Guardian 会让 Coverage 里
	// 每个维度都诚实地写着「已执行」——每句话都对，合起来却让人以为宿主机查过了。
	// Coverage 拦不住这种误读：它防的是空维度被读成阴性结论，而这里维度都非空。
	Runtime RuntimeEnv `json:"runtime"`
	// Timeouts 本次扫描中未在时限内返回、已被放弃等待的采集片段。
	//
	// 同一条原则的第三个层级：Coverage 说「哪些维度没查」，Runtime 说「查的是哪台
	// 机器」，这里说「说好要查的，有哪些没查完」。三者防的是同一种误读，而这一种
	// 最难识破——维度在清单里、状态是已执行、数字是真实的，每一处单看都没有问题，
	// 但那个 0 的真实含义是「磁盘卡在那儿了，什么都没查到」。
	Timeouts []TimedOutPart `json:"timeouts,omitempty"`
	// Unsupported 本平台没有实现的采集片段（见 platgap.go）。
	//
	// 第四个层级，粒度比前三个都细：Coverage 只声明到「维度」，而一个维度由十来个片段
	// 拼成，少掉其中两个照样显示「已执行 138 条」。与 Timeouts 形似而性质相反——超时是
	// 「本该查、这次没查完」，调大 -timeout 重扫就能补齐；这里是「本平台压根没有这项
	// 检查」，重扫一万次也不会多出一条，能给的只有别的取证手段。
	Unsupported []UnsupportedPart `json:"unsupported,omitempty"`
	// Sources 本次扫描各具体采集源的实际读取状态（见 sourcestatus.go）。
	//
	// 第五个层级，细到单个文件、命令、进程或日志通道：每个来源显式标明
	// 记录读取结果及读取盲区，避免「无告警 = 已排净」的误判。
	Sources []SourceStatus `json:"sources,omitempty"`

	WebFileInventory []string `json:"webFileInventory,omitempty"`
}
