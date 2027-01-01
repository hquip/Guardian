// Command guardian 是一个纯 Go 实现的 Windows / Linux 应急响应排查工具。
//
// 三种用法：
//
//	guardian                 启动 Web 端（默认），自动打开浏览器
//	guardian -serve -addr 0.0.0.0:8088   指定监听地址（远程 / SSH 端口转发访问）
//	guardian -cli            在终端打印一次扫描摘要（适合 SSH 快速排查）
//	guardian -json           打印完整 JSON 到 stdout
//	guardian -out a.json     将完整 JSON 写入文件
//	guardian -ioc ioc.txt    导入威胁情报（哈希 / IP / 域名 / 关键词），命中即升为高危
package main

import (
	"context"
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"guardian/action"
	"guardian/ai"
	"guardian/assets"
	"guardian/buildinfo"
	"guardian/collector/ad"
	"guardian/collector/cloud"
	"guardian/collector/container"
	"guardian/collector/forensics"
	"guardian/collector/host"
	"guardian/collector/memshell"
	"guardian/collector/ot"
	"guardian/collector/shared"
	"guardian/feed"
	"guardian/ioc"
	"guardian/model"
	"guardian/recovery"
	"guardian/report"
	"guardian/rules"
	"guardian/scan"
	"guardian/web"
)

func main() {
	cli := flag.Bool("cli", false, "在终端打印一次扫描摘要（不启动 Web 端）")
	asJSON := flag.Bool("json", false, "输出完整 JSON 到 stdout（不启动 Web 端）")
	out := flag.String("out", "", "将完整 JSON 写入指定文件（不启动 Web 端）")
	iocFile := flag.String("ioc", "", "完整扫描使用的 IOC 文件（哈希 / IP / 域名 / 关键词），命中升为高危；-watch、-yara-scan、-evidence 不读取")
	feedURL := flag.String("feed", "", "从 URL 拉取最新 IOC/银狐特征（纯文本/JSON 自动识别）并载入")
	tfKey := flag.String("threatfox-key", "", "ThreatFox Auth-Key(auth.abuse.ch 免费申请)：启动时自动拉取最新家族 IOC 并合并")
	tfMalware := flag.String("threatfox-malware", "ValleyRAT", "ThreatFox 家族名(默认 ValleyRAT，可改 win.valley_rat/Winos 等)")
	serve := flag.Bool("serve", false, "启动 Web 端（默认行为，可与 -addr / -no-open / -tls-* 搭配）")
	addr := flag.String("addr", "127.0.0.1:8088", "Web 端监听地址，如 0.0.0.0:8088")
	noOpen := flag.Bool("no-open", false, "启动 Web 端时不自动打开浏览器")
	tlsCert := flag.String("tls-cert", "", "Web 端 HTTPS 证书文件路径（PEM，需与 -tls-key 成对指定）")
	tlsKey := flag.String("tls-key", "", "Web 端 HTTPS 私钥文件路径（PEM，需与 -tls-cert 成对指定）")
	tlsSelfSigned := flag.Bool("tls-selfsigned", false, "Web 端自动生成内存自签 HTTPS 证书（ECDSA P-256，不落盘，适合远程加密访问）")
	allowFile := flag.String("allow", "", "白名单文件（路径/哈希/IP/域名/关键词），命中即降级为正常以压制误报")
	skip := flag.String("skip", "", "跳过的扫描维度(逗号分隔)：process,network,persistence,accounts,eventlog,filetimeline,weblog,cmdhistory,integrity,rules")
	otGuard := flag.Bool("ot-guard", false, "强制启用工业主机只读保护（禁止网络隔离和结束进程）")
	otDirs := flag.String("ot-dir", "", "额外本地 OT 项目及日志目录（逗号分隔）")
	otBaseline := flag.String("ot-baseline", "", "与可信的 OT 项目 SHA-256 JSON 基线对比")
	otSaveBaseline := flag.String("ot-save-baseline", "", "将已读取的 OT 项目哈希导出至新的 JSON 文件")
	cloudAudit := flag.String("cloud-audit", "", "离线导入云控制面审计日志或配置快照（.json/.jsonl/.json.gz 文件或目录）")
	logDirs := flag.String("log-dir", "", "额外扫描的日志目录（逗号分隔，例如 /data/logs,/opt/app/logs）")
	perimeterLog := flag.String("perimeter-log", "", "离线导入 VPN / 防火墙 / 堡垒机 / WAF 日志（.log/.txt/.json/.jsonl/.csv/.gz 文件或目录）")
	emailPhish := flag.String("email-phish", "", "离线导入邮件钓鱼样本（.eml/.msg/.mbox 及宏文档/附件文件或目录）并并入扫描")
	phishScan := flag.String("phish-scan", "", "独立离线分析邮件钓鱼样本与宏文档（.eml/.msg/.mbox/Office/RTF/PDF/LNK/ZIP/HTML 文件或目录），不做主机全扫")
	cloudOfficeAudit := flag.String("cloud-office-audit", "", "离线导入云办公账号审计日志（.json/.jsonl/.json.gz/.csv 文件或目录）")
	cloudLive := flag.Bool("cloud-live", false, "实时只读检查云安全组与 OSS/S3 公网暴露")
	cloudProvider := flag.String("cloud-provider", "auto", "实时云检查提供方：auto|aws|aliyun")
	cloudRegion := flag.String("cloud-region", "", "实时云检查地域")
	cloudEndpoint := flag.String("cloud-endpoint", "", "实时云检查自定义 API 端点")
	cloudAccount := flag.String("cloud-account", "", "AWS 账号 ID（用于读取账号级公开访问阻止设置）")
	cloudObjectSample := flag.Int("cloud-object-sample", 20, "每桶最多检查的对象 ACL 数量（上限 100）")
	vmwareAudit := flag.String("vmware-audit", "", "离线检查 ESXi/vCenter 日志、配置文件或已解包的支持包目录")
	vmwareLive := flag.Bool("vmware-live", false, "开启 vCenter API 实时只读检查")
	vmwareURL := flag.String("vmware-url", "", "vCenter HTTPS 地址（也可用 GOVC_URL 或 VCENTER_URL）")
	vmwareUser := flag.String("vmware-user", "", "vCenter 用户（也可用 GOVC_USERNAME 或 VCENTER_USER）")
	vmwarePass := flag.String("vmware-pass", "", "vCenter 密码（建议用 GOVC_PASSWORD 或 VCENTER_PASSWORD，避免写进命令行）")
	vmwareInsecure := flag.Bool("vmware-insecure", false, "跳过 vCenter TLS 证书校验（不安全）")
	rulesFile := flag.String("rules", "", "导入 Sigma/YARA 文件或目录，或项目简化格式规则文件")
	sigmaPath := flag.String("sigma", "", "导入标准 Sigma YAML 规则文件或目录")
	yaraPath := flag.String("yara", "", "导入标准 YARA .yar/.yara 规则文件或目录")
	memScanMB := flag.Int("memscan-mb", 1536, "内存马扫描的单进程内存上限(MB)，大堆中间件服务器可调大")
	jvmAttach := flag.Bool("jvm-attach", false, "开启 JVM-attach 深度内存马检测(向 Java 进程注入 agent 枚举 Filter/Servlet，能抓加密/自定义内存马；需目标有 JDK，属侵入式，生产慎用)")
	jvmRetransform := flag.Bool("jvm-retransform", false, "与 -jvm-attach 同用，显式开启字节码检查。警告："+memshell.JVMRetransformWarning)
	clrScan := flag.Bool("clr-scan", false, "开启 .NET CLR 深度内存马检测(用 ClrMD 读 w3wp/dotnet 进程，枚举无磁盘的内存加载程序集；需宿主有 .NET 运行时)")
	runtimeAttach := flag.Bool("runtime-attach", false, "开启 Node.js / Python 运行时深度检测（可能暂停服务或在目标中执行检查代码，仅在授权排查时启用）")
	yaraMem := flag.Bool("yara-mem", false, "开启 YARA 扫进程内存(用二进制家族规则 CobaltStrike/Mimikatz 等扫各进程内存，抓只在内存的载荷；开销较大)")
	cloudIMDS := flag.Bool("cloud-imds", false, "检查云元数据端点是否拒绝缺少令牌或必需请求头的请求（向 169.254.169.254 与 100.100.100.200 发请求）")
	k8sAPI := flag.Bool("k8s-api", false, "开启 Kubernetes API 检查(Linux：按当前 kubeconfig 运行 kubectl get，集群可能在远程)")
	evidence := flag.String("evidence", "", "采集取证证据包（Linux: .tar.gz；Windows: .zip；传 auto 用默认名）：固定关键日志/配置/历史 + SHA256 清单，可归档防篡改")
	tlCSV := flag.String("timeline-csv", "", "把攻击时间线导出为 CSV（可导入 Timesketch/Excel 做法证分析）")
	recoverOut := flag.String("recover", "", "生成 AI 快速恢复与溯源报告 HTML（基于扫描结果给出隔离、恢复、根因和验证步骤）")
	recoverDir := flag.String("recover-dir", "", "生成完整恢复编排包：计划 JSON + Windows/Linux 恢复脚本 + 批量主机运行表")
	recoverBaseline := flag.String("recover-baseline", "", "用干净基线文件复核 Linux/Windows 恢复后的主机；与 -recover-dir 一起使用时写入恢复计划")
	recoverExec := flag.String("recover-exec", "", "执行恢复阶段（当前支持 contain；需 -recover-confirm "+recovery.ConfirmToken+"）")
	recoverConfirm := flag.String("recover-confirm", "", "恢复执行确认令牌；防止误操作")
	recoverProvider := flag.String("recover-provider", "auto", "备份/快照提供方：auto|wbadmin|vss|restic|borg|rsync|timeshift|snapper|veeam|vmware|hyperv|proxmox|cloud")
	backupSource := flag.String("backup-source", "", "备份仓库/快照来源/平台标识（按 provider 解释）")
	restoreTarget := flag.String("restore-target", "", "恢复目标目录/卷/主机标识（按 provider 解释）")
	hostsFile := flag.String("hosts", "", "批量多主机恢复清单 JSON（包含 name/address/os/priority/provider/backupId）")
	aiOut := flag.String("ai-report", "", "调用 AI 生成专家级溯源与恢复报告（需 OPENAI_API_KEY 或 GUARDIAN_AI_KEY；未配置时生成本地 fallback）")
	aiFormat := flag.String("ai-format", "html", "AI 报告格式：html|json|md")
	aiModel := flag.String("ai-model", "", "AI 模型名（默认从 GUARDIAN_AI_MODEL 或 gpt-5.4-mini）")
	aiBaseURL := flag.String("ai-base-url", "", "OpenAI 兼容 Base URL（如 https://api.example.com，会自动拼 /v1/responses）")
	aiEndpoint := flag.String("ai-endpoint", "", "OpenAI 兼容 Responses API 地址（默认 https://api.openai.com/v1/responses）")
	aiKey := flag.String("ai-key", "", "AI API Key（也可用 OPENAI_API_KEY / GUARDIAN_AI_KEY）")
	aiIncludeSensitive := flag.Bool("ai-include-sensitive", false, "允许发送未脱敏路径/命令/主机名给 AI；默认关闭")
	hardenOut := flag.String("harden", "", "根据扫描结果生成一键加固脚本(.sh)：关 root 登录、封爆破源、提示装 fail2ban")
	dumpPID := flag.Int("dump-pid", 0, "dump 指定 PID 的进程内存到文件（取证留样，供离线分析/YARA）")
	procGraph := flag.Int("procgraph", 0, "打印指定 PID 的取证画像（exe/cmd/打开的 socket·文件/deleted 内存映射）")
	baseSave := flag.String("baseline-save", "", "扫描后把基线指纹(账号/持久化/内核模块/eBPF/监听端口)保存到文件，作为干净基线")
	baseDiff := flag.String("baseline-diff", "", "与指定基线文件对比，只报新增/消失项(drift 漂移检测，抓入侵后改动)")
	watchSec := flag.Int("watch", 0, "实时监控模式：每 N 秒刷新，打印新出现的进程/外联连接(应急盯现场，Ctrl+C 退出)")
	yaraScanDir := flag.String("yara-scan", "", "全盘/指定目录 YARA filescan：递归扫描该目录落地文件并报命中(如 -yara-scan /var/www 或 /)")
	tableDim := flag.String("table", "", "把指定维度以 TSV 输出便于 grep/awk 即席查询：processes|connections|persistence|accounts|eventlogs|filetimeline")
	timeoutSec := flag.Int("timeout", 180, "单个采集片段的等待上限(秒)：超时就放弃该项、继续跑其余维度，报告里会声明哪几项没查完；0 表示不限时(证据盘全量取证等确需长跑的场景)")
	// 帮助文本不写「0 = 默认 N 天」：项目里 days<=0 有四种不同含义（文件时间线 7 天、
	// 取证类 30 天、Web 访问日志与 Windows 事件日志不设窗口），写任何单个数字都只对
	// 一部分维度成立。而半真的默认值比不写更容易误导——读的人会据此推断「20 天前的事
	// 没出现是因为超出了窗口」，从而放弃一条本该查下去的线索。
	days := flag.Int("days", 0, "时间相关维度的回溯天数(文件时间线/事件日志/Web 日志/持久化取证)：0 表示各维度用自己的默认(文件时间线 7 天、取证类 30 天、Web/事件日志不设窗口)，上限 3650；入侵发生在更早时需调大，代价是扫描更慢")
	mftExport := flag.String("mft-export", "", "把完整的原始 $MFT 写入指定文件（不覆盖已有文件；Windows 需管理员），不做扫描")
	mftCSV := flag.String("mft-csv", "", "把全部 $MFT 记录清单写为 CSV（含已删除记录），不做扫描")
	mftSource := flag.String("mft-source", "", "-mft-export / -mft-csv 的来源：盘符、卷影副本设备路径、NTFS 卷镜像或已导出的原始 $MFT（仅 -mft-csv）；Windows 默认系统盘")
	mftFull := flag.Bool("mft-full", false, "扫描时读完整个系统卷 $MFT（默认最多读 64 MiB / 15 秒，仍受 -timeout 限制）")
	adRemote := flag.Bool("ad-remote", false, "域控检查时访问其他主机：跨域 GPO 与 SYSVOL、远程 CA EditFlags、远程 IIS 配置(管理共享)、注册端点 GET 实测")
	adAuthProbe := flag.Bool("ad-auth-probe", false, "在 -ad-remote 基础上用当前账户向注册端点做 NTLM 握手实测 EPA（会向目标主机发送当前账户的认证凭证）")
	correlatePaths := flag.String("correlate", "", "离线关联多台主机的已保存扫描结果 JSON（逗号分隔的文件或目录，也可在末尾追加路径），生成案件时间线与横向移动路径，不做本机扫描")
	correlateHTML := flag.String("correlate-html", "", "与 -correlate 同用：将多主机案件关联报告（含横向移动 SVG 图谱）写入 HTML 文件")
	correlateCSV := flag.String("correlate-csv", "", "与 -correlate 同用：将案件级统一时间线导出为 CSV（可导入 Timesketch/Excel）")
	correlateWindow := flag.Int("correlate-window", 24, "与 -correlate 同用：跨主机关联时间窗（小时，默认 24；0 表示不限时）")
	showVersion := flag.Bool("version", false, "打印版本号、构建信息与运行平台后退出")
	offline := registerOfflineFlags(flag.CommandLine)
	flag.Parse()
	if *otGuard {
		action.SetOTGuard(true, "CLI -ot-guard")
	}

	// -version 先于一切副作用返回：查版本不该顺带改全局状态或碰文件系统。
	if *showVersion {
		fmt.Println(buildinfo.Full())
		return
	}
	if selected, err := offlineFlagsSelected(flag.CommandLine); selected {
		offline.TimelineDays = *days
		if err == nil {
			err = runOfflineCLI(os.Stdout, *offline, *iocFile, *allowFile, *rulesFile,
				offlineOutput{json: *asJSON, out: *out, csv: *tlCSV, cli: *cli})
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "离线分析失败:", safeField(err.Error()))
			os.Exit(1)
		}
		return
	}
	if *mftExport != "" || *mftCSV != "" {
		if !runMFTExport(*mftSource, *mftExport, *mftCSV) {
			os.Exit(1)
		}
		return
	}
	if *correlatePaths != "" {
		ok := runCorrelateCLI(caseCLIConfig{
			Inputs:      splitCorrelateInputs(*correlatePaths, flag.Args()),
			WindowHours: *correlateWindow,
			AsJSON:      *asJSON,
			JSONOut:     *out,
			HTMLOut:     *correlateHTML,
			CSVOut:      *correlateCSV,
		}, os.Stdout, os.Stderr)
		if !ok {
			os.Exit(1)
		}
		return
	}
	forensics.SetMFTFullScan(*mftFull)
	ad.SetADRemote(*adRemote, *adAuthProbe)
	memshell.SetMemScanLimitMB(*memScanMB)
	memshell.SetJVMAttach(*jvmAttach)
	if *jvmRetransform {
		fmt.Fprintln(os.Stderr, "警告 (-jvm-retransform，仅与 -jvm-attach 同用)："+memshell.JVMRetransformWarning)
	}
	memshell.SetJVMRetransform(*jvmRetransform)
	memshell.SetCLRScan(*clrScan)
	memshell.SetRuntimeAttach(*runtimeAttach)
	memshell.SetYaraMem(*yaraMem)
	cloud.SetCloudIMDS(*cloudIMDS)
	container.SetK8sAPI(*k8sAPI)
	// 放在这里而不是在各扫描入口里传参：-timeout 说的是「本次运行怎么跑」，
	// 而发起扫描的地方有十几处，Web 端那两处还是 HTTP 请求触发的，够不着 flag。
	scan.SetDefaultPartTimeout(time.Duration(*timeoutSec) * time.Second)
	// -days 同理，且它此前根本没有命令行入口：ScanOptions.TimelineDays 全链路都在用、
	// Web 端两处扫描也都填了，唯独命令行没有 flag 能设置它，于是 -cli / -json / -out
	// 这些路径永远锁死在各维度的内置默认上——文件时间线只看 7 天。入侵发生在一个月
	// 以前时，命令行用户没有任何办法让它看到那段时间，而报告不会说「窗口不够」，
	// 只会显示查不到东西。
	shared.SetDefaultTimelineDays(*days)

	var imported rules.Imported
	if *rulesFile != "" {
		legacy, standard, issues, err := loadRulesPath(*rulesFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "读取规则文件失败:", err)
		} else if legacy != nil {
			memshell.SetExtraRulesText(string(legacy))
		}
		imported = standard
		for _, issue := range issues {
			fmt.Fprintf(os.Stderr, "Rules skipped: %s\n", safeField(issue.String()))
		}
	}
	if *sigmaPath != "" {
		list, skipped := rules.LoadSigma(*sigmaPath)
		imported.Sigma = append(imported.Sigma, list...)
		imported.SigmaIssues = append(imported.SigmaIssues, skipped...)
	}
	if *yaraPath != "" {
		list, skipped := rules.LoadYARA(*yaraPath)
		imported.YARA = append(imported.YARA, list...)
		imported.YARAIssues = append(imported.YARAIssues, skipped...)
	}
	if *sigmaPath != "" || len(imported.Sigma)+len(imported.SigmaIssues) > 0 {
		printRuleImport("Sigma", len(imported.Sigma), imported.SigmaIssues)
	}
	if *yaraPath != "" || len(imported.YARA)+len(imported.YARAIssues) > 0 {
		printRuleImport("YARA", len(imported.YARA), imported.YARAIssues)
	}

	scanOptions := func() scan.ScanOptions {
		opt := parseSkip(*skip)
		opt.ImportedRules = &imported
		opt.OTGuard = *otGuard
		opt.OTDirs = strings.Split(*otDirs, ",")
		opt.OTBaselinePath = *otBaseline
		opt.CloudAuditPath = *cloudAudit
		for dir := range strings.SplitSeq(*logDirs, ",") {
			if dir = strings.TrimSpace(dir); dir != "" {
				opt.LogDirs = append(opt.LogDirs, dir)
			}
		}
		opt.PerimeterLogPath = *perimeterLog
		opt.EmailPhishPath = *emailPhish
		opt.CloudOfficeAuditPath = *cloudOfficeAudit
		opt.CloudLive = *cloudLive
		opt.CloudProvider = *cloudProvider
		opt.CloudRegion = *cloudRegion
		opt.CloudEndpoint = *cloudEndpoint
		opt.CloudAccount = *cloudAccount
		opt.CloudObjectSample = *cloudObjectSample
		opt.VMwareAuditPath = *vmwareAudit
		opt.VMwareLive = *vmwareLive
		opt.VMwareURL = *vmwareURL
		opt.VMwareUser = *vmwareUser
		opt.VMwarePass = *vmwarePass
		opt.VMwareInsecure = *vmwareInsecure
		return opt
	}
	runScan := func() model.ScanResult {
		res := scanWithIOC(*iocFile, *feedURL, *tfKey, *tfMalware, *allowFile, scanOptions())
		if *otSaveBaseline != "" {
			if err := saveOTBaseline(*otSaveBaseline, res, scan.ScanAborted()); err != nil {
				fmt.Fprintln(os.Stderr, "保存 OT 基线失败:", err)
				os.Exit(1)
			}
			fmt.Fprintln(os.Stderr, "已导出 OT 基线（请核实采集范围和项目可信性）:", *otSaveBaseline)
		}
		return res
	}

	// 取证动作 / 数据 / 终端模式（一次性，不启动服务）。
	switch {
	case *watchSec > 0:
		runWatch(*watchSec)
		return
	case *yaraScanDir != "":
		sources := model.NewSourceTracker()
		hits := memshell.YaraScanDirWithRules(*yaraScanDir, memshell.WithStandardYARA(memshell.AllRules(), imported.YARA), sources.Scope(model.DimRules, "YARA filescan"))
		fmt.Printf("== 全盘 YARA filescan: %s（命中 %d）==\n", safeField(*yaraScanDir), len(hits))
		for _, h := range hits {
			fmt.Printf("  [%s] %s  规则=%s 家族=%s 命中=%s\n", h.RiskLevel, safeField(h.Path), safeField(h.Rule), safeField(h.Family), safeField(h.Matched))
		}
		for _, source := range sources.List() {
			fmt.Fprintf(os.Stderr, "YARA filescan [%s] %s: %s\n", source.Status, safeField(source.Source), safeField(source.Detail))
		}
		return
	case *phishScan != "":
		if !runPhishScan(*phishScan, *iocFile, *asJSON, *out) {
			os.Exit(1)
		}
		return
	case *tableDim != "":
		printTable(os.Stdout, runScan(), *tableDim)
		return
	case *baseSave != "":
		res := runScan()
		baseline := scan.CaptureBaseline(&res)
		if err := os.WriteFile(*baseSave, []byte(strings.Join(baseline.Lines(), "\n")), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "保存基线失败:", err)
			os.Exit(1)
		}
		if unread := baseline.UnreadInventories(); len(unread) > 0 {
			fmt.Printf("已保存不完整基线: %s（%d 项指纹，%d 类清单未完整读取）\n", *baseSave, len(baseline.Fingerprints), len(unread))
			printBaselineUncompared(unread)
		} else {
			fmt.Printf("已保存干净基线: %s（%d 项指纹）\n", *baseSave, len(baseline.Fingerprints))
		}
		return
	case *baseDiff != "":
		data, err := os.ReadFile(*baseDiff)
		if err != nil {
			fmt.Fprintln(os.Stderr, "读取基线失败:", err)
			os.Exit(1)
		}
		res := runScan()
		diff := scan.CompareBaselines(scan.ParseBaseline(string(data)), scan.CaptureBaseline(&res))
		fmt.Printf("== 基线 drift 对比：已比对项新增 %d / 消失 %d；%d 类清单未比对 ==\n", len(diff.Added), len(diff.Removed), len(diff.Uncompared))
		printBaselineUncompared(diff.Uncompared)
		fmt.Println("[新增 — 重点核实是否入侵后改动]")
		for _, s := range diff.Added {
			fmt.Println("  +", s)
		}
		fmt.Println("[消失]")
		for _, s := range diff.Removed {
			fmt.Println("  -", s)
		}
		return
	case *dumpPID > 0:
		msg, err := forensics.DumpProcessMem(*dumpPID, "")
		if err != nil {
			fmt.Fprintln(os.Stderr, "内存 dump 失败:", err)
			os.Exit(1)
		}
		fmt.Println("已 dump 进程内存:", msg)
		return
	case *procGraph > 0:
		fmt.Print(forensics.ProcessGraph(*procGraph))
		return
	case *evidence != "":
		path := *evidence
		if path == "auto" {
			path = ""
		}
		msg, err := scan.CollectEvidence(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "证据采集失败:", err)
			os.Exit(1)
		}
		fmt.Println("证据包已生成:", msg)
		return
	case *tlCSV != "":
		exportTimelineCSV(runScan(), *tlCSV)
		return
	case *recoverOut != "":
		writeRecoveryReport(runScan(), *recoverOut)
		return
	case *recoverDir != "":
		writeRecoveryArtifacts(runScan(), recovery.Options{
			Provider:      *recoverProvider,
			BackupSource:  *backupSource,
			RestoreTarget: *restoreTarget,
			BaselinePath:  *recoverBaseline,
			GuardianPath:  os.Args[0],
			WorkDir:       *recoverDir,
			HostsFile:     *hostsFile,
		})
		return
	case *recoverExec != "":
		executeRecoveryStage(runScan(), recovery.Options{
			Stage:         *recoverExec,
			Provider:      *recoverProvider,
			BackupSource:  *backupSource,
			RestoreTarget: *restoreTarget,
			GuardianPath:  os.Args[0],
			HostsFile:     *hostsFile,
		}, *recoverConfirm)
		return
	case *recoverBaseline != "":
		if (runtime.GOOS != "linux" && runtime.GOOS != "windows") || strings.TrimSpace(*skip) != "" {
			fmt.Fprintln(os.Stderr, "恢复基线复核需要在 Linux 或 Windows 恢复目标上完整扫描，不支持 -skip")
			os.Exit(1)
		}
		baseline, err := recovery.LoadBaseline(*recoverBaseline)
		if err != nil {
			fmt.Fprintln(os.Stderr, "读取恢复基线失败:", err)
			os.Exit(1)
		}
		verification := recovery.VerifyBaseline(baseline, runScan())
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(verification); err != nil {
			fmt.Fprintln(os.Stderr, "输出恢复基线复核失败:", err)
			os.Exit(1)
		}
		if !verification.Passed {
			os.Exit(2)
		}
		return
	case *aiOut != "":
		writeAIReport(runScan(), ai.Config{
			Endpoint:         *aiEndpoint,
			BaseURL:          *aiBaseURL,
			APIKey:           firstNonEmpty(*aiKey, os.Getenv("GUARDIAN_AI_KEY"), os.Getenv("OPENAI_API_KEY")),
			Model:            firstNonEmpty(*aiModel, os.Getenv("GUARDIAN_AI_MODEL")),
			IncludeSensitive: *aiIncludeSensitive,
		}, *aiOut, *aiFormat)
		return
	case *hardenOut != "":
		writeHardenScript(runScan(), *hardenOut)
		return
	case *asJSON || *out != "":
		res := runScan()
		data, _ := json.MarshalIndent(res, "", "  ")
		if *out != "" {
			if err := os.WriteFile(*out, data, 0o600); err != nil {
				fmt.Fprintln(os.Stderr, "写入失败:", err)
				os.Exit(1)
			}
			fmt.Println("已写入", *out)
			return
		}
		os.Stdout.Write(data)
		fmt.Println()
		return
	case *cli:
		printSummary(os.Stdout, runScan())
		return
	case *otSaveBaseline != "":
		runScan()
		return
	}

	// 默认：启动纯 Go Web 端。
	_ = *serve
	runServe(*addr, web.TLSConfig{
		CertFile:   *tlsCert,
		KeyFile:    *tlsKey,
		SelfSigned: *tlsSelfSigned,
	}, *iocFile, *feedURL, *tfKey, *tfMalware, *allowFile, scanOptions(), !*noOpen)
}

func printRuleImport(format string, count int, issues []rules.Issue) {
	fmt.Fprintf(os.Stderr, "%s import: %d supported, %d skipped\n", format, count, len(issues))
	for _, issue := range issues {
		fmt.Fprintf(os.Stderr, "%s skipped: %s\n", format, safeField(issue.String()))
	}
}

func loadRulesPath(path string) ([]byte, rules.Imported, []rules.Issue, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, rules.Imported{}, nil, err
	}
	if info.IsDir() {
		imported, issues := rules.LoadStandard(path)
		return nil, imported, issues, nil
	}
	if !info.Mode().IsRegular() {
		return nil, rules.Imported{}, nil, fmt.Errorf("%s: not a regular rule file or directory", path)
	}
	if rules.StandardFormat(path) != "" {
		var legacy []byte
		var imported rules.Imported
		issues := rules.Load(path, nil, func(source string, data []byte) []rules.Issue {
			parsed := rules.ParseStandard(source, data)
			if len(parsed.Sigma)+len(parsed.YARA) == 0 && memshell.IsSimplifiedRuleText(string(data)) {
				legacy = data
			} else {
				imported = parsed
			}
			return nil
		})
		return legacy, imported, issues, nil
	}
	data, err := os.ReadFile(path)
	return data, rules.Imported{}, nil, err
}

// loadIOCSet 合并「本地 IOC 文件 + 远程情报源」为一个 IOC 集合（去重）。
func loadIOCSet(iocFile, feedURL, tfKey, tfMalware string) ioc.Set {
	set := ioc.Parse(assets.SilverfoxIOCSeed) // 内置银狐 IOC 库默认载入；用户 -ioc / -feed / -threatfox-key 会在其上合并去重
	if iocFile != "" {
		if data, err := os.ReadFile(iocFile); err != nil {
			fmt.Fprintln(os.Stderr, "读取 IOC 文件失败:", err)
		} else {
			set.Merge(ioc.Parse(string(data)))
		}
	}
	if feedURL != "" {
		if data, err := feed.Fetch(feedURL); err != nil {
			fmt.Fprintln(os.Stderr, "拉取情报源失败:", err)
		} else {
			set.Merge(ioc.Parse(string(data)))
			fmt.Fprintln(os.Stderr, "已从情报源拉取最新特征:", feedURL)
		}
	}
	if tfKey != "" {
		if data, err := feed.FetchThreatFox(tfKey, tfMalware, 1000); err != nil {
			fmt.Fprintln(os.Stderr, "ThreatFox 拉取失败:", err)
		} else {
			set.Merge(ioc.Parse(string(data)))
			fmt.Fprintln(os.Stderr, "已从 ThreatFox 拉取最新", tfMalware, "IOC")
		}
	}
	return set
}

// installAbortOnInterrupt 让扫描期间的 Ctrl+C 变成「停止采集但把已拿到的东西交出来」，
// 返回的函数在扫描结束后把信号恢复成默认行为。
//
// 只在一次性扫描期间挂钩，不在 main 里全局注册，是因为另外两种模式对 Ctrl+C 的
// 期待完全不同：-watch 的帮助里就写着「Ctrl+C 退出」，-serve 按下去是要关服务器。
// 在那两处把第一下按键改成「中断当前扫描」，等于要求用户按两次才能退出——为了一个
// 新功能去改掉一个用了很久且写进帮助文本的行为，不划算。扫描一结束就 signal.Stop，
// 之后再按 Ctrl+C 仍然是立刻退出。
//
// 第二次按键直接退出，是留给「汇总阶段本身卡住」的兜底：中断只影响还没开始的采集
// 片段，如果人已经在等汇总，那唯一的出路还是杀进程，不能让工具把人困住。
func installAbortOnInterrupt() func() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		select {
		case <-ch:
		case <-done: // 扫描正常跑完，这个 goroutine 跟着退出
			return
		}
		fmt.Fprintln(os.Stderr, "\n收到中断：正在停止剩余采集，已完成的部分仍会照常输出…（再按一次立即退出）")
		scan.AbortScan()
		select {
		case <-ch:
			os.Exit(130) // 128+SIGINT，与 shell 惯例一致
		case <-done:
		}
	}()
	return func() {
		signal.Stop(ch)
		close(done)
	}
}

func printBaselineUncompared(gaps []scan.BaselineInventoryGap) {
	for _, gap := range gaps {
		fmt.Printf("  %s 未比对", gap.Prefix)
		for _, side := range []struct {
			name  string
			issue scan.BaselineInventoryIssue
		}{{"基线", gap.Baseline}, {"当前扫描", gap.Current}} {
			if side.issue.State != "" {
				fmt.Printf("；%s：%s", side.name, safeField(side.issue.State))
				if side.issue.Detail != "" {
					fmt.Printf("（%s）", safeField(side.issue.Detail))
				}
			}
		}
		fmt.Println()
	}
}

// scanWithIOC 执行一次扫描（按 skip 跳过维度），用合并后的 IOC 命中标注，并应用白名单降级。
func saveOTBaseline(path string, res model.ScanResult, aborted bool) error {
	if aborted {
		return fmt.Errorf("本次扫描已中断，拒绝导出 OT 基线")
	}
	for _, part := range res.Timeouts {
		if part.Aborted {
			return fmt.Errorf("本次扫描已中断，拒绝导出 OT 基线")
		}
		if part.Dimension == model.DimIndustrial {
			return fmt.Errorf("OT 采集未完成（%s 超时），拒绝导出基线", part.Part)
		}
	}
	for _, source := range res.SourcesByDimension(model.DimIndustrial) {
		if source.Incomplete() || source.Status == model.SourceNotFound {
			return fmt.Errorf("OT 采集源 %q 未完整读取（%s），拒绝导出基线", source.Source, source.Status)
		}
	}
	var files []model.OTProjectFile
	if res.Industrial != nil {
		files = res.Industrial.ProjectFiles
	}
	return ot.SaveBaseline(path, files)
}

func scanWithIOC(iocFile, feedURL, tfKey, tfMalware, allowFile string, opt scan.ScanOptions) model.ScanResult {
	restore := installAbortOnInterrupt()
	defer restore()

	res := scan.ScanAllWith(opt)
	set := loadIOCSet(iocFile, feedURL, tfKey, tfMalware)
	if !set.Empty() {
		n := ioc.Annotate(res, set)
		st := set.Stats()
		fmt.Fprintf(os.Stderr, "已加载 IOC：哈希 %d / IP %d / 域名 %d / 关键词 %d，命中 %d 条\n",
			st.Hashes, st.IPs, st.Domains, st.Keywords, n)
	}
	if allowFile != "" {
		if data, err := os.ReadFile(allowFile); err != nil {
			fmt.Fprintln(os.Stderr, "读取白名单失败:", err)
		} else {
			n := ioc.ApplyWhitelist(res, ioc.Parse(string(data)))
			fmt.Fprintf(os.Stderr, "已应用白名单基线，降级 %d 条误报\n", n)
		}
	}
	return *res
}

// parseSkip 把逗号分隔的维度名解析为扫描开关。
func parseSkip(skip string) scan.ScanOptions {
	var opt scan.ScanOptions
	for _, s := range strings.Split(skip, ",") {
		switch strings.TrimSpace(strings.ToLower(s)) {
		case "process", "proc":
			opt.SkipProcess = true
		case "network", "net":
			opt.SkipNetwork = true
		case "persistence", "persist":
			opt.SkipPersistence = true
		case "accounts", "account":
			opt.SkipAccounts = true
		case "eventlog", "log":
			opt.SkipEventLogs = true
		case "filetimeline", "file":
			opt.SkipFileTimeline = true
		case "weblog", "web":
			opt.SkipWebLog = true
		case "cmdhistory", "cmd":
			opt.SkipCmdHistory = true
		case "integrity":
			opt.SkipIntegrity = true
		case "rules", "yara":
			opt.SkipRules = true
		}
	}
	return opt
}

// runServe 启动纯 Go Web 端（阻塞），可预置 IOC / 白名单、启用 HTTPS/TLS 并自动打开浏览器。
func runServe(addr string, tlsOpt web.TLSConfig, iocFile, feedURL, tfKey, tfMalware, allowFile string, opt scan.ScanOptions, open bool) {
	tlsCfg, fingerprint, err := tlsOpt.Build(addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "TLS 配置错误:", err)
		os.Exit(1)
	}

	srv := web.NewServer()
	srv.SetScanOptions(opt)
	if set := loadIOCSet(iocFile, feedURL, tfKey, tfMalware); !set.Empty() {
		srv.SetIOC(set)
	}
	if allowFile != "" {
		if data, err := os.ReadFile(allowFile); err != nil {
			fmt.Fprintln(os.Stderr, "读取白名单失败:", err)
		} else {
			srv.SetAllowText(string(data))
		}
	}

	// 无论监听地址是否为回环，一律启用 token。回环不是可信边界：本机任意低权用户都能
	// 访问 127.0.0.1:8088，而 Web 端能杀进程、删账号、整机断网。启动时把 token 拼进
	// 自动打开的 URL，所以对操作员是无感的。
	authToken, err := newAccessToken()
	if err != nil {
		fmt.Fprintln(os.Stderr, "生成访问 token 失败:", err)
		os.Exit(1)
	}
	srv.SetAuthToken(authToken)
	external := webAddrNeedsToken(addr)

	scheme := "http"
	if tlsCfg != nil {
		scheme = "https"
	}
	url := scheme + "://" + addr + "/"
	if strings.HasPrefix(addr, ":") || strings.HasPrefix(addr, "0.0.0.0:") || strings.HasPrefix(addr, "[::]:") {
		url = scheme + "://127.0.0.1" + addr[strings.LastIndex(addr, ":"):] + "/"
	}
	openURL := addAccessToken(url, authToken)
	fmt.Println("== Guardian 应急响应 Web 端 ==", buildinfo.Short())
	fmt.Println("访问地址:", openURL, "（按 Ctrl+C 退出）")
	fmt.Println("访问 Token:", authToken)
	if tlsCfg != nil {
		if tlsOpt.SelfSigned {
			fmt.Println("HTTPS 已启用（内存自签证书，24 小时有效；首次访问请在浏览器核对下方指纹）")
		} else {
			fmt.Println("HTTPS 已启用（证书:", tlsOpt.CertFile, "）")
		}
		fmt.Println("证书 SHA-256 指纹:", fingerprint)
	} else if external {
		fmt.Println("⚠ 正在监听非回环地址：全程明文 HTTP，token 与取证数据会在网络上裸奔。")
		fmt.Println("  建议加上 -tls-selfsigned（或 -tls-cert/-tls-key）启用 HTTPS，或改用 SSH 端口转发：ssh -L 8088:127.0.0.1:8088 <host>")
	}
	if open {
		go func() {
			time.Sleep(800 * time.Millisecond)
			openBrowser(openURL)
		}()
	}
	if err := srv.RunTLS(addr, tlsCfg); err != nil {
		fmt.Fprintln(os.Stderr, "Web 服务退出:", err)
		os.Exit(1)
	}
}

func webAddrNeedsToken(addr string) bool {
	host := listenHost(addr)
	if host == "" {
		return true
	}
	if strings.EqualFold(host, "localhost") {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return true
	}
	return !ip.IsLoopback()
}

func listenHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		return strings.Trim(host, "[]")
	}
	if strings.HasPrefix(addr, ":") {
		return ""
	}
	if i := strings.LastIndex(addr, ":"); i > 0 {
		return strings.Trim(addr[:i], "[]")
	}
	return strings.Trim(addr, "[]")
}

func newAccessToken() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func addAccessToken(rawURL, token string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Set("token", token)
	u.RawQuery = q.Encode()
	return u.String()
}

// openBrowser 尽力在系统默认浏览器中打开 url（失败不影响服务）。
func openBrowser(url string) {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		_ = exec.Command("open", url).Start()
	default:
		_ = exec.Command("xdg-open", url).Start()
	}
}

func printSummary(w io.Writer, r model.ScanResult) {
	// 抬头这三行同样过 safeField。主机名和 Platform/PlatformVer 在 Linux 上来自
	// /etc/os-release——被调查机器上一个普通文本文件，拿下这台机器的人改得动，一个
	// \x1b[2A 就能让下面几行盖在抬头上。ToolVersion（ldflags 注入）和 ScanTime
	// （time.Format 的产物）确实不是一个危险级别，但「逐个判断这一列的来源应该是干净
	// 的」正是 printTable 那段注释说不能做的事：判断今天对，等哪天来源换了就悄悄失效。
	// 干净的值原样返回不分配，代价为零。
	fmt.Fprintf(w, "== Guardian 应急扫描 == (工具版本 %s)\n", safeField(r.ToolVersion))
	fmt.Fprintf(w, "主机: %s  系统: %s %s (%s)\n", safeField(r.Host.Hostname),
		safeField(r.Host.Platform), safeField(r.Host.PlatformVer), safeField(r.Host.KernelArch))
	fmt.Fprintf(w, "时间: %s  耗时: %dms\n", safeField(r.ScanTime), r.DurationMs)
	fmt.Fprintf(w, "进程 %d | 连接 %d | 自启 %d | 账号 %d | 日志 %d | 高危 %d 可疑 %d 关注 %d\n\n",
		r.Summary.ProcessCount, r.Summary.ConnectionCount, r.Summary.PersistenceCount,
		r.Summary.AccountCount, r.Summary.EventLogCount,
		r.Summary.HighCount, r.Summary.MediumCount, r.Summary.LowCount)
	if ot := r.Industrial; ot != nil && ot.Detected {
		fmt.Fprintf(w, "[ OT/ICS 只读检查 ] %s｜产品：%s｜禁止网络隔离和结束进程\n",
			safeField(ot.HostRole), safeField(strings.Join(ot.Products, "、")))
		fmt.Fprintf(w, "  协议会话 %d | 项目文件 %d | 日志告警 %d | 风险发现 %d\n",
			len(ot.ProtocolSessions), len(ot.ProjectFiles), len(ot.LogAlerts), len(ot.Findings))
		for _, finding := range ot.Findings {
			fmt.Fprintf(w, "  (%s) %s: %s\n", safeField(string(finding.RiskLevel)), safeField(finding.Target), safeField(finding.Detail))
		}
	}
	if r.Summary.SilverFoxCount > 0 {
		fmt.Fprintf(w, "🦊 检测到疑似银狐木马(ValleyRAT/Winos) %d 处！请重点排查标记项。\n\n", r.Summary.SilverFoxCount)
	}
	if r.IntrusionPath != nil {
		fmt.Fprintf(w, "入侵路径还原：%s\n\n", safeField(r.IntrusionPath.Summary))
	}

	// 下面五段打的全是被调查主机上的内容——进程名、命令行、文件路径、日志正文。终端这条
	// 路和 TSV 那条路面对的是同一批数据，但威胁不一样：TSV 怕分隔符，终端怕 ESC 和退格。
	// 一个名叫 "evil.exe\b\b\b\b\b\b\b\bgood.exe" 的进程在这里会打成 good.exe，而管道里的
	// 字节完全正确，grep 和 diff 都发现不了。判定理由那一列（%v 打的 RiskReasons）同样要
	// 过：它经常把命令行片段原样嵌进去佐证结论。详见 safefield.go。
	fmt.Fprintln(w, "[ 风险进程 ]")
	for _, p := range r.Processes {
		if p.RiskLevel == model.RiskHigh || p.RiskLevel == model.RiskMedium {
			fmt.Fprintf(w, "  (%s) pid=%d %s  %s\n    %v\n", p.RiskLevel, p.PID,
				safeField(p.Name), safeField(p.Exe), safeFieldSlice(p.RiskReasons))
		}
	}
	fmt.Fprintln(w, "[ 风险连接 ]")
	for _, c := range r.Connections {
		if c.RiskLevel == model.RiskHigh || c.RiskLevel == model.RiskMedium {
			fmt.Fprintf(w, "  (%s) %s %s -> %s:%d  pid=%d %s\n    %v\n",
				c.RiskLevel, safeField(c.Proto), safeField(c.LocalAddr), safeField(c.RemoteAddr),
				c.RemotePort, c.PID, safeField(c.ProcessName), safeFieldSlice(c.RiskReasons))
		}
	}
	fmt.Fprintln(w, "[ 风险自启 ]")
	for _, p := range r.Persistence {
		if p.RiskLevel == model.RiskHigh || p.RiskLevel == model.RiskMedium {
			fmt.Fprintf(w, "  (%s) [%s] %s -> %s\n    %v\n", p.RiskLevel, safeField(p.Category),
				safeField(p.Name), safeField(p.Command), safeFieldSlice(p.RiskReasons))
		}
	}
	fmt.Fprintln(w, "[ 风险账号 ]")
	for _, a := range r.Accounts {
		if a.RiskLevel == model.RiskHigh || a.RiskLevel == model.RiskMedium {
			fmt.Fprintf(w, "  (%s) %s uid=%d %s  shell=%s\n    %v\n", a.RiskLevel,
				safeField(a.Username), a.UID, safeField(a.PasswdStatus), safeField(a.Shell),
				safeFieldSlice(a.RiskReasons))
		}
	}
	fmt.Fprintln(w, "[ 风险日志事件 ]")
	for _, e := range r.EventLogs {
		if e.RiskLevel == model.RiskHigh || e.RiskLevel == model.RiskMedium {
			src := safeField(e.Channel)
			if e.EventID > 0 {
				src = fmt.Sprintf("%s/%d", src, e.EventID)
			}
			fmt.Fprintf(w, "  (%s) %s [%s] %s\n    %v\n", e.RiskLevel, safeField(e.Time), src,
				safeField(e.Category), safeFieldSlice(e.RiskReasons))
		}
	}
	// 下面三段不过 safeField，这是有意的，理由和上面那几列不一样：它们打的不是采集到的
	// 数据，而是本工具对自己的说明——维度名和片段名是包内常量，缺口理由是 declareUnsupported
	// 三个调用点上的编译期字面量，覆盖状态是 coverage.go 里的四个常量。不是「这些来源
	// 应该是干净的」这种推测，是这些串在结构上就到不了被调查的那台机器。
	//
	// 哪天有人把 err.Error() 拼进 declareUnsupported 的 reason，这个前提就没了——那时
	// 该做的是给它包上，而不是相信这条注释。
	printUnrunDimensions(w, r)
	printTimeouts(w, r)
	printPlatformGaps(w, r)
	printOptInNotes(w, r)
	printSourceStatus(w, r)
}

// printOptInNotes 列出因未显式开启而没有执行的检查。
func printOptInNotes(w io.Writer, r model.ScanResult) {
	for _, c := range r.Coverage {
		if c.Dimension != "自启/持久化" || (!c.Ran() && c.Status != model.CoveragePartial) {
			continue
		}
		if notes := scan.OptInNotes(runtime.GOOS); len(notes) > 0 {
			fmt.Fprintln(w, "\n[ 默认关闭的检查项 ]")
			for _, n := range notes {
				fmt.Fprintln(w, "  -", n)
			}
		}
	}
}

// printSourceStatus 列出本次扫描中未完整读取的采集源。
//
// Source 与 Detail 可能携带目标机路径或系统错误信息，因此统一经过 safeField 清洗。
func printSourceStatus(w io.Writer, r model.ScanResult) {
	inc := r.IncompleteSources()
	if len(inc) == 0 {
		return
	}
	fmt.Fprintf(w, "\n[ 采集源受限 %d/%d ] %s\n", len(inc), len(r.Sources), r.SourceHeadline())
	for _, s := range inc {
		if s.Detail != "" {
			fmt.Fprintf(w, "  - [%s] %s / %s：%s\n", s.Status, safeField(s.Dimension), safeField(s.Source), safeField(s.Detail))
		} else {
			fmt.Fprintf(w, "  - [%s] %s / %s\n", s.Status, safeField(s.Dimension), safeField(s.Source))
		}
	}
}

// printPlatformGaps 列出本平台没有的检查项。
//
// 必须单独打印，不能指望上面两个函数带出来：有片段级缺口的维度状态仍是「已执行」
// （它确实跑了其余九个片段、采到上百条），Ran() 为真，printUnrunDimensions 一个字
// 都不会显示；它也不是超时，printTimeouts 同样看不见。于是在 Windows 上跑完，屏幕上
// 只有「自启/持久化 138 条」，读的人合理地以为 rootkit 也过了一遍——而终端是最常用
// 的入口，报告和 Web 端的清单他可能根本不会去看。
//
// 措辞用「本平台没有」而不是「未检查」：后者听起来像这次没查、下次能补，会把人
// 引向一次注定无用的重扫。
func printPlatformGaps(w io.Writer, r model.ScanResult) {
	if len(r.Unsupported) == 0 {
		return
	}
	fmt.Fprintf(w, "\n[ 本平台没有的检查项 %d ] 以下方向本工具在 %s 上没有实现，相关维度的结果里不含它们的证据：\n",
		len(r.Unsupported), runtime.GOOS)
	for _, u := range r.Unsupported {
		fmt.Fprintf(w, "  - %s / %s：%s\n", u.Dimension, u.Part, u.Reason)
	}
}

// printTimeouts 列出本次没跑完的采集片段。
//
// 与 printUnrunDimensions 并列而不是合并：那份清单只覆盖「维度」这一粒度，而超时
// 是片段级的——「自启/持久化」里 Webshell 扫描卡住、其余十项跑完，维度带着部分
// 结果，只报维度名说不清差的是哪一块。运行环境判定和主机信息这两项更是压根不在
// 覆盖清单里，卡住了在那份清单上一个字都不会出现。
func printTimeouts(w io.Writer, r model.ScanResult) {
	if len(r.Timeouts) == 0 {
		return
	}
	fmt.Fprintf(w, "\n[ 未完成的采集 ] %s\n", r.TimeoutHeadline())
	for _, s := range r.TimeoutScope() {
		fmt.Fprintln(w, "  -", s)
	}
}

// printUnrunDimensions 列出本次未执行的采集维度。
//
// 放在摘要最后而不是省略：上面「风险 X」小节为空时读起来就是「没问题」，
// 但如果对应维度根本没跑，这个「没问题」是无效结论。终端输出是最常用的入口，
// 也是最容易漏掉这个前提的地方——报告和 Web 端都有专门的采集范围清单，这里必须至少给一行提醒。
func printUnrunDimensions(w io.Writer, r model.ScanResult) {
	var unrun []string
	for _, c := range r.Coverage {
		if !c.Ran() && c.Status != model.CoveragePartial {
			unrun = append(unrun, c.Dimension+"（"+c.Status+"）")
		}
	}
	if len(unrun) == 0 {
		return
	}
	fmt.Fprintf(w, "\n[ 未执行的维度 %d/%d ] 以下维度本次未采集，其对应结论为空不代表无异常：\n", len(unrun), len(r.Coverage))
	for _, s := range unrun {
		fmt.Fprintln(w, "  -", s)
	}
}

// exportTimelineCSV 把攻击时间线导出为 CSV（可导入 Timesketch/Excel 做法证分析）。
func exportTimelineCSV(r model.ScanResult, path string) {
	f, err := os.Create(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "创建 CSV 失败:", err)
		os.Exit(1)
	}
	if err := errors.Join(writeTimelineCSV(f, r), f.Close()); err != nil {
		fmt.Fprintln(os.Stderr, "写入 CSV 失败:", err)
		os.Exit(1)
	}
	fmt.Printf("已导出攻击时间线 CSV: %s（%d 条）\n", path, len(r.Timeline))
}

func writeTimelineCSV(out io.Writer, r model.ScanResult) error {
	w := csv.NewWriter(out)
	if err := w.Write([]string{"time", "unix", "kind", "risk", "summary", "detail"}); err != nil {
		return err
	}
	for _, e := range r.Timeline {
		if err := w.Write([]string{report.SanitizeCSVCell(e.Time), strconv.FormatInt(e.Unix, 10), report.SanitizeCSVCell(e.Kind), report.SanitizeCSVCell(string(e.RiskLevel)), report.SanitizeCSVCell(e.Summary), report.SanitizeCSVCell(e.Detail)}); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}

// writeRecoveryReport 生成 AI 快速恢复与溯源报告：输出恢复优先级、根因候选、证据和验证清单。
func writeRecoveryReport(r model.ScanResult, path string) {
	data, err := report.RecoveryHTML(r)
	if err != nil {
		fmt.Fprintln(os.Stderr, "生成恢复报告失败:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "写入恢复报告失败:", err)
		os.Exit(1)
	}
	plan := report.BuildRecoveryReport(r)
	fmt.Printf("已生成 AI 快速恢复与溯源报告: %s\n", path)
	fmt.Printf("事件等级: %s  置信度: %s\n", plan.IncidentLevel, plan.Confidence)
	fmt.Printf("推荐恢复模式: %s\n", plan.RestoreMode)
}

// writeRecoveryArtifacts 生成恢复编排包：计划 JSON、系统脚本和批量恢复运行表。
func writeRecoveryArtifacts(r model.ScanResult, opt recovery.Options) {
	plan := recovery.BuildPlan(r, opt)
	paths, err := recovery.WriteArtifacts(plan, opt.WorkDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "生成恢复编排包失败:", err)
		os.Exit(1)
	}
	fmt.Println("已生成恢复编排包:")
	for _, p := range paths {
		fmt.Println(" -", p)
	}
	fmt.Printf("事件等级: %s  置信度: %s\n", plan.IncidentLevel, plan.Confidence)
	fmt.Printf("推荐恢复模式: %s\n", plan.RestoreMode)
	fmt.Println("危险动作执行令牌:", recovery.ConfirmToken)
}

// writeAIReport 调用 AI 生成专家级溯源与恢复报告；无 key 时降级为本地规则报告。
func writeAIReport(r model.ScanResult, cfg ai.Config, path, format string) {
	plan := recovery.BuildPlan(r, recovery.Options{GuardianPath: os.Args[0]})
	rep, err := ai.NewClient(cfg).Analyze(context.Background(), r, plan)
	if err != nil {
		fmt.Fprintln(os.Stderr, "AI 报告降级为本地生成:", err)
	}
	var data []byte
	var encErr error
	switch strings.ToLower(format) {
	case "json":
		data, encErr = ai.JSON(rep)
	case "md", "markdown", "text":
		data = []byte(rep.RawModelText)
	default:
		data, encErr = ai.HTML(rep)
	}
	if encErr != nil {
		fmt.Fprintln(os.Stderr, "生成 AI 报告失败:", encErr)
		os.Exit(1)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "写入 AI 报告失败:", err)
		os.Exit(1)
	}
	fmt.Println("已生成 AI 溯源与恢复报告:", path)
	fmt.Println("模型:", rep.Model, "脱敏:", rep.Redacted, "fallback:", rep.FallbackGenerated)
}

// executeRecoveryStage 执行需要确认的恢复阶段；未提供确认令牌时仅打印 dry-run。
func executeRecoveryStage(r model.ScanResult, opt recovery.Options, confirm string) {
	plan := recovery.BuildPlan(r, opt)
	result := recovery.ExecuteStage(plan, opt.Stage, confirm)
	data, _ := json.MarshalIndent(result, "", "  ")
	fmt.Println(string(data))
	if len(result.Errors) > 0 {
		os.Exit(1)
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// writeHardenScript 根据扫描结果生成一键加固脚本：关 root 登录、封爆破源、提示装 fail2ban。
func writeHardenScript(r model.ScanResult, path string) {
	var b strings.Builder
	b.WriteString("#!/bin/bash\n# Guardian 自动生成的加固脚本 —— 请务必先审阅再执行！\n# 生成时间: " + time.Now().Format(time.RFC3339) + "\nset -e\n\n")

	sshIssue := false
	for _, p := range r.Persistence {
		if strings.Contains(p.Command, "PermitRootLogin yes") || strings.Contains(p.Command, "PasswordAuthentication yes") {
			sshIssue = true
		}
	}
	if sshIssue {
		b.WriteString("# [SSH] 收紧登录策略（确认密钥可用后再禁用密码认证）\n")
		b.WriteString("cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak.$(date +%s)\n")
		b.WriteString("sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config\n")
		b.WriteString("# sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config\n")
		b.WriteString("systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true\n\n")
	}

	var ips []string
	seen := map[string]bool{}
	for _, e := range r.EventLogs {
		if e.Channel != "btmp" {
			continue
		}
		if f := strings.Fields(e.Detail); len(f) > 0 && net.ParseIP(f[0]) != nil && !seen[f[0]] {
			seen[f[0]] = true
			ips = append(ips, f[0])
		}
	}
	if len(ips) > 0 {
		b.WriteString("# [封禁] 爆破来源 IP（来自 btmp 失败登录聚合）\n")
		for _, ip := range ips {
			b.WriteString("iptables -A INPUT -s " + ip + " -j DROP\n")
		}
		b.WriteString("\n")
	}
	b.WriteString("# [建议] 安装 fail2ban 自动封禁爆破：\n#   apt-get install -y fail2ban  # Debian/Ubuntu\n#   yum install -y fail2ban      # RHEL/CentOS\n")

	if err := os.WriteFile(path, []byte(b.String()), 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "写入加固脚本失败:", err)
		os.Exit(1)
	}
	fmt.Printf("已生成加固脚本: %s（封禁 %d 个爆破源, SSH加固=%v）\n", path, len(ips), sshIssue)
}

// runWatch 实时监控模式：每 interval 秒枚举进程/连接，打印新出现的项（应急盯现场）。
func runWatch(interval int) {
	fmt.Printf("== Guardian 实时监控（每 %ds 刷新，Ctrl+C 退出）==\n", interval)
	seenP := map[int32]bool{}
	seenC := map[string]bool{}
	first := true
	for {
		procs := host.CollectProcesses()
		pidNames := make(map[int32]string, len(procs))
		for _, p := range procs {
			pidNames[p.PID] = p.Name
		}
		for _, p := range procs {
			if seenP[p.PID] {
				continue
			}
			seenP[p.PID] = true
			if !first {
				mark := ""
				if p.RiskLevel == model.RiskHigh || p.RiskLevel == model.RiskMedium {
					mark = " [" + string(p.RiskLevel) + "]"
				}
				fmt.Printf("[%s][新进程%s] pid=%d %s  %s\n", time.Now().Format("15:04:05"), mark, p.PID,
					safeField(p.Name), safeField(p.Cmdline))
			}
		}
		for _, c := range host.CollectConnections(pidNames) {
			if c.RemoteAddr == "" || c.RemotePort == 0 {
				continue
			}
			key := fmt.Sprintf("%s:%d>%s:%d", c.LocalAddr, c.LocalPort, c.RemoteAddr, c.RemotePort)
			if seenC[key] {
				continue
			}
			seenC[key] = true
			if !first {
				fmt.Printf("[%s][新连接] %s:%d -> %s:%d  pid=%d %s\n", time.Now().Format("15:04:05"),
					safeField(c.LocalAddr), c.LocalPort, safeField(c.RemoteAddr), c.RemotePort,
					c.PID, safeField(c.ProcessName))
			}
		}
		first = false
		time.Sleep(time.Duration(interval) * time.Second)
	}
}

// printTable 把指定维度以 TSV 输出（配合 grep/awk 实现 OSQuery 式即席查询）。
//
// 每一个字符串字段都过 safeField，无差别地过——不去逐个判断「这一列的来源应该是干净的」。
// 那种判断今天对，等哪天某个采集器换了数据来源就悄悄失效了，而失效的表现是一张列数不对的
// 表，没有任何地方会报错。数字字段（%d）和 RiskLevel 不过：前者根本不可能带出分隔符，
// 后者的值域是本包的四个常量，由 TestRiskLevelConstantsNeedNoEscaping 钉住。
//
// 输出走 io.Writer 而不是直接 fmt.Printf 到 stdout，是为了让测试能真的调用这个函数。
// 这次改动最可能出的错不是 safeField 写错，而是六张表二十来个字段里漏包了一个；而把列
// 复制一份到测试里去拼的做法恰好测不到漏包——它测的是那份副本。
func printTable(w io.Writer, r model.ScanResult, dim string) {
	switch strings.ToLower(dim) {
	case "processes", "process", "proc":
		fmt.Fprintln(w, "pid\tppid\trisk\tname\texe\tcmdline")
		for _, p := range r.Processes {
			fmt.Fprintf(w, "%d\t%d\t%s\t%s\t%s\t%s\n", p.PID, p.PPID, p.RiskLevel,
				safeField(p.Name), safeField(p.Exe), safeField(p.Cmdline))
		}
	case "connections", "conn", "net":
		fmt.Fprintln(w, "proto\tlocalAddr\tlport\tremoteAddr\trport\tstatus\tpid\trisk")
		for _, c := range r.Connections {
			fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%d\t%s\t%d\t%s\n", safeField(c.Proto),
				safeField(c.LocalAddr), c.LocalPort, safeField(c.RemoteAddr), c.RemotePort,
				safeField(c.Status), c.PID, c.RiskLevel)
		}
	case "persistence", "persist":
		fmt.Fprintln(w, "risk\tcategory\tname\tcommand")
		for _, p := range r.Persistence {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", p.RiskLevel, safeField(p.Category),
				safeField(p.Name), safeField(p.Command))
		}
	case "accounts", "account":
		fmt.Fprintln(w, "user\tuid\tshell\tpasswd\trisk")
		for _, a := range r.Accounts {
			fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\n", safeField(a.Username), a.UID,
				safeField(a.Shell), safeField(a.PasswdStatus), a.RiskLevel)
		}
	case "eventlogs", "eventlog", "log":
		fmt.Fprintln(w, "time\tchannel\trisk\tcategory\tdetail")
		for _, e := range r.EventLogs {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", safeField(e.Time), safeField(e.Channel),
				e.RiskLevel, safeField(e.Category), safeField(e.Detail))
		}
	case "filetimeline", "file":
		// 带上 trustTime 列：mtime 被篡改时它才是这个文件的真实时间，
		// 只输出 mtime 会让下游的 awk/sort 按伪造的时间排序。
		fmt.Fprintln(w, "modTime\ttrustTime\trisk\tpath\tsize")
		for _, f := range r.FileTimeline {
			trust := "-"
			if f.Timestomp {
				trust = f.TrustTime
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\n", safeField(f.ModTime), safeField(trust),
				f.RiskLevel, safeField(f.Path), f.Size)
		}
	default:
		fmt.Fprintln(os.Stderr, "未知维度:", dim, "（可选 processes|connections|persistence|accounts|eventlogs|filetimeline）")
	}
}
