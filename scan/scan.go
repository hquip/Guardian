package scan

import (
	"context"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"guardian/action"
	"guardian/buildinfo"
	"guardian/collector/ad"
	"guardian/collector/cloud"
	"guardian/collector/dataai"
	"guardian/collector/database"
	"guardian/collector/devops"
	"guardian/collector/email"
	"guardian/collector/forensics"
	"guardian/collector/host"
	"guardian/collector/mail"
	"guardian/collector/memshell"
	"guardian/collector/middleware"
	"guardian/collector/oa"
	"guardian/collector/ot"
	"guardian/collector/perimeter"
	"guardian/collector/persistence"
	"guardian/collector/shared"
	"guardian/collector/supplychain"
	"guardian/collector/vmware"
	"guardian/model"
	"guardian/rules"
)

// ScanOptions 控制本次扫描启用哪些维度（零值表示全部启用）。
type ScanOptions struct {
	OTGuard           bool
	OTDirs            []string
	OTBaselinePath    string
	SkipProcess       bool
	SkipNetwork       bool
	SkipPersistence   bool
	SkipAccounts      bool
	SkipEventLogs     bool
	SkipFileTimeline  bool
	SkipWebLog        bool
	SkipCmdHistory    bool
	SkipIntegrity     bool
	SkipRules         bool
	ImportedRules     *rules.Imported
	LogDirs           []string // 额外扫描的日志目录。
	CloudAuditPath    string   // 离线云控制面审计日志文件或目录；留空不导入。
	PerimeterLogPath  string   // 离线边界设备日志文件或目录；留空不导入。
	EmailPhishPath    string   // 离线邮件钓鱼样本（.eml/.msg/.mbox 及宏文档/附件）文件或目录；留空不导入。
	CloudLive         bool
	CloudProvider     string
	CloudRegion       string
	CloudEndpoint     string
	CloudAccount      string
	CloudObjectSample int

	CloudOfficeAuditPath string // 离线云办公审计日志文件或目录；留空不导入。

	VMwareAuditPath string
	VMwareLive      bool
	VMwareURL       string
	VMwareUser      string
	VMwarePass      string
	VMwareInsecure  bool
	// TimelineDays 时间相关维度的采集回溯天数：文件时间线、事件日志、Web 日志、
	// 持久化取证都按它过滤。> 0 时所有片段一致采用它（上限 timelineDaysMax）。
	//
	// 0 不是「某一个默认天数」，而是「各片段用自己的默认」，这些默认彼此不同：文件
	// 时间线 7 天、取证类 30 天、Web 访问日志与 Windows 事件日志不设窗口。差异是有
	// 理由的（见 effectiveDays），但它意味着留空时同一次扫描里的几个维度并不共享
	// 同一个时间窗——做跨维度时间关联前得知道这件事。
	//
	// 这行原先写的是「0 = 默认 7 天」，那个数字只对文件时间线成立，取证类一直是 30。
	// 一个只对部分片段成立的数字写成整个字段的默认值，比不写更容易误导：读的人会据此
	// 推断「20 天前的事件没出现是因为超出了窗口」，从而放弃一条本该查下去的线索。
	// 所以这里不复述任何天数，只说清 0 的含义并指向唯一的出处。
	TimelineDays int
	// PartTimeout 单个采集片段的等待上限。
	//
	// 0 表示跟随全局设定（命令行 -timeout，未指定时为 3 分钟），负数表示不设超时。
	// 零值默认开启而不是默认关闭：忘记设这个字段的调用方，应该落到「卡住能自己
	// 恢复」的那一侧。
	PartTimeout time.Duration
}

// partTimeout 解析出实际生效的单片段上限（0 表示不计时）。
func (o ScanOptions) partTimeout() time.Duration {
	switch {
	case o.PartTimeout < 0:
		return 0
	case o.PartTimeout > 0:
		return o.PartTimeout
	default:
		// 字段留空的调用方跟随 -timeout。Web 端的两处扫描只填了 TimelineDays，
		// 靠这一条继承用户在命令行上的设定，不必把 flag 一路传进 HTTP handler。
		return defaultPartLimit()
	}
}

// 两个不在覆盖清单里的伪维度名。运行环境判定与主机基础信息不是可选的采集维度，
// 但它们同样会卡住，超时记录需要一个归属。
const (
	dimRuntime = "运行环境"
	dimHost    = "主机信息"
)

// runtimeEnvPair 让 CollectRuntimeEnv 的两个返回值能过 runPart——泛型只接受单个返回值。
type runtimeEnvPair struct {
	env   model.RuntimeEnv
	items []model.PersistenceItem
}

type forensicsPersistSnapshot struct {
	findings      []model.PersistenceItem
	ebpfInventory []string
}

// scanProgress 保存当前扫描步骤描述，供 Web 端 scanning 页实时展示。
var scanProgress atomic.Value

func setProgress(s string) { scanProgress.Store(s) }

// CurrentProgress 返回当前扫描步骤描述（空闲时为空串）。
func CurrentProgress() string {
	if v := scanProgress.Load(); v != nil {
		return v.(string)
	}
	return ""
}

// ScanAll 执行一次默认全量扫描（启用全部维度）。
func ScanAll() *model.ScanResult { return ScanAllWith(ScanOptions{}) }

// ScanAllWith 按选项执行一次扫描：主机 + 进程 + 网络 + 持久化 + 账号 + 日志 + 文件时间线
// + Web 日志 + 命令历史 + 系统完整性，聚合攻击时间线并汇总统计；被 Skip 的维度结果为空。
func ScanAllWith(opt ScanOptions) *model.ScanResult {
	start := time.Now()
	forceOT := opt.OTGuard || action.OTGuardFromEnv()
	if forceOT {
		action.SetOTGuard(true, "扫描配置强制启用 OT/ICS 保护")
	}
	tr := newTimeoutTracker(opt.partTimeout())
	st := model.NewSourceTracker()
	defer shared.BindSourceTracker(st)()
	shared.ResetAbort() // 同一进程里可以连着扫很多次（Web 端），上一次的中断状态不能带进这一次

	// 运行环境自证不受任何 -skip 影响，也不挂在某个维度下：它不是一项可选的检查，
	// 而是整份结果的适用范围声明。跳过一个维度只是少查一块，而不知道自己跑在哪儿，
	// 会让查到的一切被安到错误的机器头上——容器里的一次扫描，每个维度都会诚实地
	// 报「已执行」，读的人却以为宿主机体检过了。
	setProgress("确认运行环境…")
	renv := runVitalPart(tr, dimRuntime, "运行环境判定", func() runtimeEnvPair {
		e, it := host.CollectRuntimeEnv()
		return runtimeEnvPair{env: e, items: it}
	})
	runtimeEnv, escapeItems := renv.env, renv.items
	if runtimeEnv.Kind == "" {
		// 超时会让这里退回零值，而零值的 Kind 是空串——报告模板会把空串当成
		// 「旧版本导入的结果」，措辞完全不对。宁可说「判定没跑完」。
		runtimeEnv = model.RuntimeEnv{Kind: model.EnvUnknown, Scope: []string{
			"运行环境判定未在时限内完成，无法确认本次采集是否受容器、WSL 等隔离环境遮挡；" +
				"若本机实际跑在容器内，下列各维度的结论只适用于该容器，不适用于宿主机",
		}}
	}

	var procs []model.ProcessInfo
	var memShell []model.MemShellItem
	if !opt.SkipProcess {
		setProgress("采集进程…")
		procs = runPart(tr, "进程", "进程列表", 1, host.CollectProcesses)
		gpuProcesses := append([]model.ProcessInfo(nil), procs...)
		if scored := runPart(tr, model.DimProcess, host.PartGPUMiner, 1,
			func() []model.ProcessInfo { return host.CollectGPUMiners(gpuProcesses) }); scored != nil {
			procs = scored
		}
		setProgress("扫描中间件内存马…")
		// 内存马扫描可能触发 JVM attach / CLR 读取，天生比其他片段慢。
		memShell = runPart(tr, "中间件内存马", "中间件内存马扫描", slowPartMult,
			func() []model.MemShellItem { return memshell.CollectMemShell(procs) }) // 扫描 java/tomcat/w3wp/php 等并标注 procs
	}
	pidNames := make(map[int32]string, len(procs))
	for _, p := range procs {
		pidNames[p.PID] = p.Name
	}
	var conns []model.Connection
	if !opt.SkipNetwork {
		setProgress("采集网络连接…")
		conns = runPart(tr, "网络连接", "网络连接", 1,
			func() []model.Connection { return host.CollectConnections(pidNames) })
	}
	if ot.DetectRuntime(procs, conns) {
		action.SetOTGuard(true, "扫描检测到 OT/ICS 进程或工业协议端口")
	}
	setProgress("只读采集 OT/ICS…")
	otCtx, cancelOT := context.WithCancel(context.Background())
	industrial := runPart(tr, ot.Part, ot.Part, 1, func() *model.IndustrialInfo {
		return ot.CollectWithContext(otCtx, ot.Options{
			ForceGuard: forceOT, ExtraDirs: opt.OTDirs, BaselinePath: opt.OTBaselinePath, TimelineDays: opt.TimelineDays,
		}, procs, conns)
	})
	cancelOT()
	if industrial != nil && industrial.Detected {
		action.SetOTGuard(true, "扫描识别为 "+industrial.HostRole)
	}

	var persist []model.PersistenceItem
	var enabledProbes []string
	var kernelModules []string
	var ebpfInventory []string
	var webFileInventory []string
	if !opt.SkipPersistence {
		enabledProbes = enabledOptInProbes(runtime.GOOS)
		setProgress("采集自启/持久化、Webshell、Rootkit…")
		// 这个维度由十来个独立子采集拼成，逐个计时而不是整体包一个超时：
		// Webshell 扫描要遍历整个 web 目录，是最容易卡住的一个，而它卡住
		// 没有理由把已经采到的自启项、Rootkit 检查结果一起丢掉。
		// 用 platgap.go 里的常量而不是各写各的字面量：这几个片段在某一侧平台是空壳，
		// 缺口声明要靠片段名跟这里对上，敲错一个字就会挂到不存在的片段上——而这种错
		// 编译器不报、报告照样渲染，只是白说一句话。
		const dim = model.DimPersistence
		persist = runPart(tr, dim, "自启项", 1, persistence.CollectPersistence)
		persist = append(persist, runPart(tr, dim, host.PartSilverFox, 1, host.CollectSilverFoxArtifacts)...)
		persist = append(persist, runPart(tr, dim, ad.Part, slowPartMult, ad.CollectADTriage)...)
		persist = append(persist, runPart(tr, dim, middleware.PartWebshell, slowPartMult, middleware.CollectWebshell)...)
		type webTamperResult struct {
			findings  []model.PersistenceItem
			inventory []string
		}
		webTamper := runPart(tr, dim, middleware.PartWebTamper, slowPartMult, func() webTamperResult {
			findings, inventory := middleware.CollectWebTamper()
			return webTamperResult{findings, inventory}
		})
		persist = append(persist, webTamper.findings...)
		webFileInventory = webTamper.inventory
		persist = append(persist, runPart(tr, dim, middleware.PartAudit, 1, middleware.CollectMiddlewareAudit)...)
		persist = append(persist, runPart(tr, dim, "hosts 篡改", 1, host.CollectHostsTamper)...)
		persist = append(persist, runPart(tr, dim, host.PartHiddenProcs, 1, host.CollectHiddenProcs)...)
		persist = append(persist, runPart(tr, dim, host.PartRootkit, 1, host.CollectRootkitExtra)...)
		kernelModules = runPart(tr, dim, host.KernelBaselinePart, 1, host.CollectKernelModuleNames)
		persist = append(persist, runPart(tr, dim, "勒索信痕迹", 1, host.CollectRansomNotes)...)
		persist = append(persist, runPart(tr, dim, "防御绕过", 1, host.CollectDefenseEvasion)...)
		persist = append(persist, runPart(tr, dim, database.Part, slowPartMult, database.CollectDatabaseCompromise)...)
		persist = append(persist, runPart(tr, dim, mail.Part, slowPartMult, mail.CollectMailCompromise)...)
		persist = append(persist, runPart(tr, dim, supplychain.Part, slowPartMult, supplychain.CollectSupplyChain)...)
		persist = append(persist, runPart(tr, dim, devops.Part, slowPartMult, devops.CollectDevOpsCompromise)...)
		persist = append(persist, runPart(tr, dim, oa.Part, slowPartMult, func() []model.PersistenceItem {
			return oa.CollectOACompromiseWithin(opt.TimelineDays)
		})...)
		persist = append(persist, runPart(tr, dim, dataai.Part, slowPartMult, dataai.CollectDataAICompromise)...)
		persist = append(persist, runPart(tr, dim, "国产化安全模块", 1, host.CollectDomesticSecurity)...) // 麒麟 KYSEC / 统信签名校验 / 欧拉 secDetector
		persist = append(persist, runPart(tr, dim, "浏览器扩展", 1, persistence.CollectBrowserExt)...)
		forensics := runPart(tr, dim, serverForensicsPart, slowPartMult,
			func() forensicsPersistSnapshot { return CollectForensicsPersist(opt.TimelineDays) }) // SSH/提权/计划任务/无文件
		persist = append(persist, forensics.findings...)
		ebpfInventory = forensics.ebpfInventory
		persist = append(persist, runPart(tr, dim, cloud.PartEnvironment, 1, cloud.CollectEnvironment)...)
		persist = append(persist, runPart(tr, dim, cloud.PartIMDS, 1, cloud.CollectIMDS)...)
		persist = append(persist, runPart(tr, dim, vmware.PartHost, 1, vmware.CollectLocalHost)...)
		persist = append(persist, escapeItems...) // 容器逃逸面：仅当本工具正跑在容器内且命中判据时非空
		persist = shared.SortPersistence(persist)
	}
	var accounts []model.AccountItem
	if !opt.SkipAccounts {
		setProgress("采集账号安全…")
		accounts = runPart(tr, "账号安全", "账号与登录", 1, host.CollectAccounts)
	}
	var eventLogs []model.EventLogItem
	if !opt.SkipEventLogs {
		setProgress("采集日志审计…")
		const dim = model.DimLogAudit
		eventLogs = runPart(tr, dim, shared.PartSysLog, slowPartMult,
			func() []model.EventLogItem { return collectEventRules(opt, forensics.CollectEventLogs) })
		eventLogs = append(eventLogs, runLogDiscovery(tr, opt, opt.TimelineDays, forensics.CollectDiscoveredLogs)...)
		eventLogs = append(eventLogs, runPart(tr, dim, middleware.PartServerLog, slowPartMult,
			func() []model.EventLogItem { return middleware.CollectWebServerLogs(opt.TimelineDays) })...) // error.log + Tomcat 等攻击痕迹
		eventLogs = append(eventLogs, runPart(tr, dim, mail.PartLog, slowPartMult,
			func() []model.EventLogItem { return mail.CollectMailLogs(opt.TimelineDays) })...)
		eventLogs = append(eventLogs, runPart(tr, dim, host.PartDNSTunnel, 1,
			func() []model.EventLogItem { return host.CollectDNSTunnelLogs(opt.TimelineDays) })...)
		eventLogs = append(eventLogs, runPart(tr, dim, partBrowserHist, 1, forensics.CollectBrowserHistory)...) // 给「文件从哪来」补上来源与发起页
		if opt.CloudAuditPath != "" {
			eventLogs = append(eventLogs, runPart(tr, dim, cloud.PartAudit, 1,
				func() []model.EventLogItem { return cloud.CollectAudit(opt.CloudAuditPath, opt.TimelineDays) })...)
		}
		if opt.PerimeterLogPath != "" {
			eventLogs = append(eventLogs, runPart(tr, dim, perimeter.PartPerimeter, 1,
				func() []model.EventLogItem { return perimeter.CollectPerimeter(opt.PerimeterLogPath, opt.TimelineDays) })...)
		}
		if opt.CloudOfficeAuditPath != "" {
			eventLogs = append(eventLogs, runPart(tr, dim, cloud.PartOfficeAudit, 1,
				func() []model.EventLogItem {
					return cloud.CollectOfficeAudit(opt.CloudOfficeAuditPath, opt.TimelineDays)
				})...)
		}
		if opt.CloudLive {
			eventLogs = append(eventLogs, runPart(tr, dim, cloud.PartLive, 1,
				func() []model.EventLogItem { return collectCloudLive(opt) })...)
		}
		if opt.EmailPhishPath != "" {
			eventLogs = append(eventLogs, runPart(tr, dim, email.PartPhishing, 1,
				func() []model.EventLogItem { return email.CollectPhishing(opt.EmailPhishPath, opt.TimelineDays) })...)
		}
		eventLogs = append(eventLogs, collectVMwareLogs(tr, opt)...)
	}
	var fileTimeline []model.FileTimelineItem
	if !opt.SkipFileTimeline {
		setProgress("扫描文件时间线…")
		// 全盘遍历，本工具里最慢的一项，也是最容易被断连的网络挂载点卡死的一项。
		fileTimeline = runPart(tr, model.DimFileTimeline, shared.PartFileWalk, slowPartMult,
			func() []model.FileTimelineItem {
				return forensics.CollectFileTimeline(opt.TimelineDays, forensics.CollectConfigTimeline)
			})
	}
	var webLogs []model.WebLogItem
	if !opt.SkipWebLog {
		setProgress("分析 Web 访问日志…")
		collected := runPart(tr, model.DimWebLog, middleware.PartAccessLog, slowPartMult,
			func() webRulesResult { return collectWebRules(opt, middleware.CollectWebAccessLog) })
		webLogs, eventLogs = collected.logs, append(eventLogs, collected.findings...)
	}
	recordSigmaOmissions(opt)
	var cmdHistory []model.CmdHistoryItem
	if !opt.SkipCmdHistory {
		setProgress("分析命令历史…")
		cmdHistory = runPart(tr, "命令历史", "命令历史", 1, forensics.CollectCmdHistory)
	}
	var integrity []model.IntegrityItem
	if !opt.SkipIntegrity {
		setProgress("校验系统命令完整性…")
		// rpm -V / dpkg -V 要重算整个包数据库的哈希，在包多的机器上分钟级是常态。
		integrity = runPart(tr, "系统命令完整性", "包管理器校验", slowPartMult, host.CollectIntegrity)
	}
	var ruleHits []model.RuleHitItem
	if !opt.SkipRules {
		setProgress("规则引擎扫描…")
		const dim = model.DimRules
		imported := opt.importedRules()
		configured := memshell.WithStandardYARA(memshell.AllRules(), imported.YARA)
		rules.RecordIssues(shared.SourceFor(dim, "YARA import"), imported.YARAIssues)
		ruleHits = runPart(tr, dim, "文件规则扫描", slowPartMult,
			func() []model.RuleHitItem {
				return memshell.CollectRuleHitsScoped(configured, shared.SourceFor(dim, "文件规则扫描"))
			})
		ruleHits = append(ruleHits, runPart(tr, dim, "进程内存规则扫描", slowPartMult,
			func() []model.RuleHitItem {
				return memshell.CollectMemRuleHitsScoped(procs, configured, shared.SourceFor(dim, "进程内存规则扫描"))
			})...) // -yara-mem 开启时扫进程内存
	}

	setProgress("采集程序执行痕迹…")
	execArtifacts := runPart(tr, "程序执行痕迹", "执行痕迹", 1, forensics.CollectExecArtifacts)

	setProgress("采集网络现场快照…")
	netRecon := runPart(tr, "网络现场快照", "网络现场", 1, host.CollectNetRecon)

	setProgress("汇总研判…")
	res := model.ScanResult{
		// 主机名是这份报告的抬头，中断路径必须保住它：一份不知道来自哪台机器的
		// 进程列表，正是中断最该抢救、也最容易白抢救的东西。
		Host:          runVitalPart(tr, dimHost, "主机基础信息", host.CollectHost),
		ScanTime:      start.Format("2006-01-02 15:04:05"),
		ToolVersion:   buildinfo.Short(),
		Processes:     procs,
		Connections:   conns,
		Industrial:    industrial,
		Persistence:   persist,
		EnabledProbes: enabledProbes,
		KernelModules: kernelModules,
		EbpfInventory: ebpfInventory,
		Accounts:      accounts,
		EventLogs:     eventLogs,
		FileTimeline:  fileTimeline,
		WebLogs:       webLogs,
		CmdHistory:    cmdHistory,
		Integrity:     integrity,
		RuleHits:      ruleHits,
		MemShell:      memShell,
		ExecArtifacts: execArtifacts,
		NetRecon:      netRecon,
		Runtime:       runtimeEnv,
		Timeouts:      tr.list(),
		Unsupported:   shared.UnsupportedParts(),
		Sources:       st.List(),

		WebFileInventory: webFileInventory,
	}
	host.AnnotateSilverFox(&res)
	AnnotateFamilies(&res)
	res.EventLogs = append(res.EventLogs, CollectCorrelations(&res)...) // 内置关联研判引擎
	res.Timeline = BuildTimeline(&res)
	res.Summary = summarize(res)
	res.Coverage = buildCoverage(opt, &res) // 必须在 Timeline/Summary 之后：它要统计各维度最终条目数
	res.IntrusionPath = BuildIntrusionPath(&res)
	res.Summary.IntrusionPathCount = len(res.IntrusionPath.Chains)
	res.DurationMs = time.Since(start).Milliseconds()
	setProgress("")
	return &res
}

func runLogDiscovery(tr *timeoutTracker, opt ScanOptions, days int, collect func(int, []string) []model.EventLogItem) []model.EventLogItem {
	if collect == nil {
		return nil
	}
	return runPart(tr, model.DimLogAudit, forensics.PartLogDiscovery, slowPartMult,
		func() []model.EventLogItem { return collect(days, opt.LogDirs) })
}

// Resummarize 在扫描结果的风险等级被外部（如 IOC 命中）修改后，重算统计概览。
func Resummarize(r *model.ScanResult) {
	if r == nil {
		return
	}
	r.IntrusionPath = BuildIntrusionPath(r)
	r.Summary = summarize(*r)
}

func summarize(r model.ScanResult) model.Summary {
	s := model.Summary{
		ProcessCount:       len(r.Processes),
		ConnectionCount:    len(r.Connections),
		PersistenceCount:   len(r.Persistence),
		AccountCount:       len(r.Accounts),
		EventLogCount:      len(r.EventLogs),
		FileTimelineCount:  len(r.FileTimeline),
		WebLogCount:        len(r.WebLogs),
		TimelineCount:      len(r.Timeline),
		CmdHistoryCount:    len(r.CmdHistory),
		IntegrityCount:     len(r.Integrity),
		RuleHitCount:       len(r.RuleHits),
		MemoryAnomalyCount: len(r.MemoryAnomalies),
		FindingCount:       len(r.Findings),
		MemShellScanned:    len(r.MemShell),
		ExecArtifactCount:  len(r.ExecArtifacts),
		NetReconCount:      len(r.NetRecon),
	}
	if r.IntrusionPath != nil {
		s.IntrusionPathCount = len(r.IntrusionPath.Chains)
	}
	for _, m := range r.MemShell {
		if len(m.Hits) > 0 {
			s.MemShellCount++
		}
	}
	for _, f := range r.FileTimeline {
		if f.Timestomp {
			s.TimestompCount++
		}
	}
	count := func(level model.RiskLevel) {
		switch level {
		case model.RiskHigh:
			s.HighCount++
		case model.RiskMedium:
			s.MediumCount++
		case model.RiskLow:
			s.LowCount++
		}
	}
	if r.Industrial != nil {
		s.OTFindingCount = len(r.Industrial.Findings)
		for _, finding := range r.Industrial.Findings {
			count(finding.RiskLevel)
		}
	}
	sf := func(reasons []string) {
		gotSF, gotFam := false, false
		for _, rs := range reasons {
			if !gotSF && strings.Contains(rs, host.SilverFoxTag) {
				s.SilverFoxCount++
				gotSF = true
			}
			if !gotFam && strings.Contains(rs, familyTag) {
				s.FamilyCount++
				gotFam = true
			}
		}
	}
	for _, p := range r.Processes {
		count(p.RiskLevel)
		sf(p.RiskReasons)
	}
	for _, c := range r.Connections {
		count(c.RiskLevel)
		sf(c.RiskReasons)
	}
	for _, p := range r.Persistence {
		count(p.RiskLevel)
		sf(p.RiskReasons)
	}
	for _, a := range r.Accounts {
		count(a.RiskLevel)
		sf(a.RiskReasons)
	}
	for _, e := range r.EventLogs {
		count(e.RiskLevel)
		sf(e.RiskReasons)
	}
	for _, f := range r.FileTimeline {
		count(f.RiskLevel)
		sf(f.RiskReasons)
	}
	for _, w := range r.WebLogs {
		count(w.RiskLevel)
		sf(w.RiskReasons)
	}
	for _, c := range r.CmdHistory {
		count(c.RiskLevel)
		sf(c.RiskReasons)
	}
	for _, it := range r.Integrity {
		count(it.RiskLevel)
		sf(it.RiskReasons)
	}
	for _, rh := range r.RuleHits {
		count(rh.RiskLevel)
		sf(rh.RiskReasons)
	}
	for _, a := range r.MemoryAnomalies {
		count(a.RiskLevel)
		sf(a.RiskReasons)
	}
	for _, f := range r.Findings {
		if f.Standalone {
			count(f.RiskLevel)
			sf(f.RiskReasons)
		}
	}
	for _, a := range r.ExecArtifacts {
		count(a.RiskLevel)
		sf(a.RiskReasons)
	}
	for _, n := range r.NetRecon {
		count(n.RiskLevel)
		sf(n.RiskReasons)
	}
	return s
}

func collectCloudLive(opt ScanOptions) []model.EventLogItem {
	return cloud.CollectLive(cloud.LiveOptions{
		Enabled: opt.CloudLive, Provider: opt.CloudProvider, Region: opt.CloudRegion,
		Endpoint: opt.CloudEndpoint, Account: opt.CloudAccount, ObjectSample: opt.CloudObjectSample,
		Timeout: opt.partTimeout(),
	})
}

func collectVMwareLogs(tr *timeoutTracker, opt ScanOptions) []model.EventLogItem {
	const dim = model.DimLogAudit
	var events []model.EventLogItem
	if opt.VMwareAuditPath != "" {
		events = runPart(tr, dim, vmware.PartAudit, 1, func() []model.EventLogItem {
			return vmware.CollectAudit(opt.VMwareAuditPath, opt.TimelineDays)
		})
	}
	if opt.VMwareLive {
		events = append(events, runPart(tr, dim, vmware.PartLive, 1, func() []model.EventLogItem {
			return vmware.CollectLive(vmware.LiveOptions{
				Enabled: opt.VMwareLive, URL: opt.VMwareURL, User: opt.VMwareUser,
				Pass: opt.VMwarePass, Insecure: opt.VMwareInsecure, Timeout: opt.partTimeout(),
			})
		})...)
	}
	return events
}
