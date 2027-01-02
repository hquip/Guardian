package model

import (
	"slices"
	"strconv"
	"strings"
)

// CoverageItem 一个采集维度在本次扫描中的执行情况。
//
// 存在的理由：报告里某个维度是空的，可能是「查了，这台机器很干净」，也可能是
// 「这个维度在当前平台没有实现」或「被 -skip 关掉了」。这三种情况在界面上长得一模一样，
// 而结论截然相反。取证报告最不能出现的就是让人把「没查」读成「没事」，
// 所以每次扫描都必须自带一份「我查了什么、没查什么、为什么没查」的清单。
type CoverageItem struct {
	Dimension    string `json:"dimension"`              // 维度名，与界面标签一致
	Status       string `json:"status"`                 // 已执行 / 未完整采集 / 已跳过 / 本平台不支持 / 超时中止
	Count        int    `json:"count"`                  // 采集到的条目数
	SourceIssues int    `json:"sourceIssues,omitempty"` // 本维度中未完整读取的采集源数
	Note         string `json:"note"`                   // 未执行的原因，或该平台上的替代覆盖途径与盲区说明
}

// Ran 报告该维度本次是否真的执行过。
//
// 给出方法而不是让调用方比对 Status 字面量：状态串同时被 Web 模板、HTML 报告模板和
// 统计代码消费，散落三处的 == "已执行" 会在措辞调整时静默失效——而失效的方向是
// 把未执行的维度显示成已执行，正好是这份清单要防的那件事。
func (c CoverageItem) Ran() bool { return c.Status == CoverageDone }

const (
	CoverageDone        = "已执行"
	CoveragePartial     = "未完整采集"
	CoverageSkipped     = "已跳过"
	CoverageUnsupported = "本平台不支持"
	// CoverageTimeout 该维度有采集片段没在时限内返回。
	//
	// 单列一档而不是归进「已执行」，是因为这两者的差别恰恰是这份清单存在的理由：
	// 一个跑完了的空维度意味着「干净」，一个卡住的空维度意味着「不知道」。都标成
	// 「已执行 0 条」，读的人没有任何办法把它们分开。
	CoverageTimeout  = "超时中止"
	platAll          = "all"
	noteSkippedByOpt = "本次扫描通过参数显式跳过该维度"
)

// coverageDim 维度的静态声明：它在哪些平台上真有实现。
//
// 这张表是对使用者的承诺，一旦与实际编译进去的实现脱节，它就从「自证」变成了
// 新的谎言——比没有清单更糟。TestCoverageClaimsMatchImplementation 会在每个平台上
// 抽查那些「只要机器在运行就必然非空」的维度，把表与实现钉在一起。
type coverageDim struct {
	name  string
	plats []string // 支持的 GOOS 列表，platAll 表示全平台
	note  string   // 不支持时给出的替代覆盖说明
}

var coverageDims = []coverageDim{
	{name: "进程", plats: []string{platAll}},
	{name: "中间件内存马", plats: []string{platAll}},
	{name: "网络连接", plats: []string{platAll}},
	{
		name:  DimPersistence,
		plats: []string{platAll},
		// 这句说明的存在理由：国产化环境里主力防护往往不是 SELinux 而是 KYSEC，
		// 而一台 KYSEC 被关掉的麒麟，如果报告里对此只字不提，读的人无从知道
		// 这是「查了没问题」还是「根本没这个维度」。
		note: "Linux 侧还包含国产化自研安全模块的状态（银河麒麟 KYSEC 的总开关、" +
			"六个子模块与引导参数，统信 UOS 的 ELF 签名校验，openEuler secDetector 守护进程），" +
			"无论是否命中判定都会给出一条状态陈述；发行版未识别为国产化系统时会显式声明" +
			"「本次未检查这些模块」，而不是让该维度悄悄空着。KYSEC 的完整状态依赖 getstatus，" +
			"该命令不可用或权限不足时同样单独声明并给出复核办法",
	},
	{name: "账号安全", plats: []string{"windows", "linux", "darwin"}},
	{
		name:  DimLogAudit,
		plats: []string{"windows", "linux", "darwin"},
		note: "macOS 侧包括 Unified Log 与 FSEvents；FSEvents 按日志分片的修改时间回溯，" +
			"读取受限时会声明权限缺口。" +
			"Windows 侧含事件日志、PowerShell 脚本块正文（4104，未开启 ScriptBlockLogging 时" +
			"本维度会给出取证盲区声明）、USBSTOR/WPD 外接设备接入历史，以及回收站 $I 删除记录" +
			"（后两者取自注册表与文件系统，是全量历史，不受回溯天数限制）；" +
			"Linux 侧为 auth.log/auditd/wtmp、可疑命令历史，以及回收站删除记录" +
			"（freedesktop .trashinfo，覆盖各用户家目录与各数据盘挂载点上的回收站，" +
			"同样是全量历史、不受回溯天数限制；同一目录经 bind mount／容器视图" +
			"被多次看到时按 inode 去重，不重复计入）。" +
			"两侧的回收站采集都只上报命中判定的删除——一台机器的回收站里躺着几百个文件，" +
			"全报出来这个维度就成了噪声源；也都受权限限制：读不到其他账号的回收站" +
			"（Windows 需管理员、Linux 需 root），受限时给出显式声明而不是让结果悄悄变空。" +
			"两侧还共同包含浏览器下载与访问记录（Chrome/Edge/Firefox 等，覆盖本机全部账号的" +
			"配置文件，同样是全量历史、不受回溯天数限制）：只上报命中判定的条目，正常浏览" +
			"记录不采集展示；浏览器运行时数据库会被占用、其他账号的数据需管理员权限，" +
			"读不到时给出显式声明；本工具只解析主库不解析预写日志，存在未合并的 -wal 时" +
			"最近一段记录不在结果中，会单独声明并给出补齐办法。" +
			"Linux 侧也有 USB 外接设备接入历史，但证据强度与 Windows 明显不同，两侧结论不可混用：" +
			"这边取自内核日志（journalctl -k、/var/log/kern.log 等，都读不到时退到 dmesg）" +
			"与 /sys 当前连接快照，而内核日志会按大小轮转、能被 root 直接清除、非 root 时两条路" +
			"全都读不到——所以这一维度为空只代表「本次读到的日志里没有」，不能读成「这台机器" +
			"没接过外接存储」；Windows 侧取自注册表，那是设备拔走后仍长期留存的全量历史。" +
			"为此每次采集都附一条采集范围声明，写明实际读了哪几个文件、覆盖到的时间窗，" +
			"以及 UAS 移动硬盘这类内核不打印总线地址、无法关联回设备的盲区。" +
			"另外本维度的条目数有上限（事件日志本身能有几万条），触顶时按风险排序保留高分项" +
			"并插入一条截断声明——此时这里显示的条数是「呈现了多少」而不是「发现了多少」",
	},
	{name: DimFileTimeline, plats: []string{platAll}},
	{name: DimWebLog, plats: []string{platAll}},
	{name: "命令历史", plats: []string{platAll}},
	{
		name:  "系统命令完整性",
		plats: []string{"linux"},
		// Windows 上不是不查，而是走另一条路：这句说明能省掉一次「为什么 Windows 没有完整性校验」的误解。
		note: "依赖 rpm -V / dpkg -V 的包管理器基线，Windows 侧的二进制校验由「自启/持久化」维度的签名与路径检查覆盖",
	},
	{name: "规则引擎", plats: []string{platAll}},
	{
		name:  "程序执行痕迹",
		plats: []string{"windows", "linux"},
		note:  "Windows 采集 Prefetch/UserAssist 等；Linux 采集 auditd、临时目录可执行文件、运行进程、journal 与进程记账",
	},
	{name: "网络现场快照", plats: []string{"windows", "linux", "darwin"}},
	{name: DimIndustrial, plats: []string{platAll}, note: "只读检查本机进程、套接字及已知或指定的 OT 路径；不探测 PLC 或 SCADA 设备"},
	{name: "攻击时间线", plats: []string{platAll}},
}

// supportedOn 判断维度是否在指定平台上有实现。
func (d coverageDim) supportedOn(goos string) bool {
	for _, p := range d.plats {
		if p == platAll || p == goos {
			return true
		}
	}
	return false
}

// BuildCoverage 汇总指定平台、跳过设置和持久化检查说明对应的覆盖情况。
func BuildCoverage(goos string, r *ScanResult, skipped map[string]bool, persistenceNotes []string) []CoverageItem {
	return buildCoverage(goos, r, skipped, persistenceNotes, false)
}

// BuildOfflineCoverage reports evidence analysis without making live-platform claims.
func BuildOfflineCoverage(r *ScanResult, analyzed map[string]bool) []CoverageItem {
	return buildCoverage("", r, analyzed, nil, true)
}

func buildCoverage(goos string, r *ScanResult, dimensions map[string]bool, persistenceNotes []string, offline bool) []CoverageItem {
	if r == nil {
		return nil
	}
	count := map[string]int{
		"进程":       len(r.Processes),
		"中间件内存马":   len(r.MemShell) + len(r.MemoryAnomalies),
		"网络连接":     len(r.Connections),
		"自启/持久化":   len(r.Persistence),
		"账号安全":     len(r.Accounts),
		"日志审计":     len(r.EventLogs),
		"文件时间线":    len(r.FileTimeline),
		"Web 访问日志": len(r.WebLogs),
		"命令历史":     len(r.CmdHistory),
		"系统命令完整性":  len(r.Integrity),
		"规则引擎":     len(r.RuleHits),
		"程序执行痕迹":   len(r.ExecArtifacts),
		"网络现场快照":   len(r.NetRecon),
		"攻击时间线":    len(r.Timeline),
	}
	if offline {
		for _, f := range r.Findings {
			if f.Standalone && f.Category == DimIntegrity {
				count[DimIntegrity]++
			}
		}
	}

	timedOut := timedOutDims(r.Timeouts)
	gaps := unsupportedByDim(r.Unsupported)
	srcs := sourcesByDim(r.Sources)
	if r.Industrial != nil {
		count[DimIndustrial] = len(r.Industrial.Findings)
	}

	out := make([]CoverageItem, 0, len(coverageDims))
	for _, d := range coverageDims {
		// 片段级缺口与来源盲区先并进说明，让后面的 switch 无论走哪条分支都带着它。塞进某一条
		// 分支就会被另一条吃掉，而超时那条恰恰最需要它：读的人正在逐项确认这个维度
		// 到底缺了什么，此时「有一项没查完」「有两项本平台压根没有」「有来源无权限」都得说。
		//
		// 整个维度都不支持时不再合并：那时说某个片段没有是废话。
		note := d.note
		srcIssues := 0
		supported := offline || d.supportedOn(goos)
		skipped := dimensions[d.name]
		if offline {
			skipped = !dimensions[d.name]
			note = "仅分析提供的离线证据；未采集现场主机"
			if skipped {
				note = "提供的离线证据未覆盖该维度"
			}
		}
		if supported {
			note = MergeGapNote(note, gaps[d.name])
			if !skipped {
				note, srcIssues = MergeSourceGapNote(note, srcs[d.name])
			}
		}
		if d.name == DimPersistence && !skipped {
			for _, n := range persistenceNotes {
				if note != "" {
					note += "；"
				}
				note += n
			}
		}
		it := CoverageItem{Dimension: d.name, Count: count[d.name], SourceIssues: srcIssues, Note: note}
		switch {
		case !supported:
			// 平台不支持优先于「已跳过」：即便用户加了 -skip，事实仍是这个平台没有这项能力，
			// 报成「已跳过」会让人以为去掉参数就能查到。
			it.Status = CoverageUnsupported
			it.Count = 0
		case skipped:
			it.Status = CoverageSkipped
			it.Count = 0
			if it.Note == "" {
				it.Note = noteSkippedByOpt
			}
		case len(timedOut[d.name]) > 0:
			// Count 照实保留，不清零：这个维度可能由多个子采集拼成，卡住一个不代表
			// 另外几个没采到东西。清零会把已经拿到的证据一起抹掉，而那些是真的。
			it.Status = CoverageTimeout
			it.Note = mergeTimeoutNote(it.Note, timedOut[d.name], it.Count)
		case slices.ContainsFunc(srcs[d.name], func(s SourceStatus) bool { return s.Status == SourceHitLimit }):
			it.Status = CoveragePartial
		default:
			it.Status = CoverageDone
		}
		out = append(out, it)
	}
	return out
}

// mergeTimeoutNote 把超时说明并进该维度原有的说明里。
//
// 追加而不是替换：原有说明讲的是这个维度平时覆盖到什么（比如日志审计那段很长的
// 数据源清单），超时之后那些信息一样有用——读的人需要同时知道「本该查什么」和
// 「这次差了哪一块」。
func mergeTimeoutNote(base string, parts []string, count int) string {
	n := "以下采集未在时限内返回，本次已放弃等待：" + strings.Join(parts, "、") +
		"。该维度当前的 " + strconv.Itoa(count) + " 条结果是不完整的——这里的空或少是「没查完」，不是「没发现」；" +
		"可用 -timeout 调大单项上限后重扫，或先确认对应的磁盘/网络挂载点是否正常"
	if base == "" {
		return n
	}
	return n + "。（该维度的常规覆盖说明：" + base + "）"
}
