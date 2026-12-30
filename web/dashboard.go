package web

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardian/action"
	"guardian/collector/memshell"
	"guardian/ioc"
	"guardian/model"
	"guardian/report"
	"guardian/scan"
)

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	scanning, hasLast, res := s.scanning, s.hasLast, s.last
	aborting := s.abortingLocked()
	scanDays := s.scanDays
	stats := s.iocSet.Stats()
	var diff scan.DiffReport
	if s.hasPrev {
		diff = scan.Diff(s.prev, res)
	}
	s.mu.Unlock()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if !hasLast {
		if !scanning {
			s.startScan()
		}
		_, _ = w.Write([]byte(scanningPage(aborting)))
		return
	}

	page := buildPage(res, stats)
	page.Diff = diff
	page.Scanning = scanning
	page.Aborting = aborting
	page.Days = scanDays
	q := r.URL.Query()
	page.Msg = q.Get("msg")
	page.Err = q.Get("err")
	options := make(url.Values)
	for _, key := range []string{"aiModel", "provider", "backupSource", "restoreTarget"} {
		if value := q.Get(key); value != "" {
			options.Set(key, value)
		}
	}
	options.Set("format", "ai")
	page.AIReportHTML = "/report?" + options.Encode()
	options.Set("format", "ai-json")
	page.AIReportJSON = "/report?" + options.Encode()
	if err := dashboardTmpl.Execute(w, page); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// ===== 模板数据 =====

type highlight struct {
	Kind   string
	Label  string
	Detail string
	Level  string
}

func (h highlight) Tab() string {
	switch h.Kind {
	case "进程":
		return "process"
	case "网络":
		return "network"
	case "自启":
		return "persistence"
	case "账号":
		return "accounts"
	case "日志":
		return "eventlog"
	case "文件":
		return "filetimeline"
	case "Web日志":
		return "weblog"
	case "命令历史":
		return "cmdhist"
	case "完整性":
		return "integrity"
	default:
		return "overview"
	}
}

type pageData struct {
	AIReportHTML string
	AIReportJSON string

	Res       model.ScanResult
	Generated string
	IOC       ioc.Stats
	Highs     []highlight
	Diff      scan.DiffReport
	Scanning  bool
	Aborting  bool // 已请求停止扫描、尚未收尾：按钮换成「正在停止…」，避免被当成没反应
	Msg       string
	Err       string
	Days      int // 当前采集回溯天数（0=默认7），用于时间线工具栏展示
	// Audit 本工具在这台机器上执行过的处置动作。放进首页而不是只落盘：使用者不会主动去
	// 翻 ~/.guardian 下的文件，而排查过程中「刚才是不是已经封过这个 IP 了」是高频问题。
	Audit     []action.AuditEntry
	AuditPath string
	// UnrunDims 本次未执行的采集维度数（平台不支持 + 被跳过）。在标签上挂个数字，
	// 是为了让人在读某个空标签页之前就先看到「有维度没跑」，而不是读完得出错误结论再回头发现。
	UnrunDims     int
	RunDims       int
	UnreadSources int
}

func (p pageData) CoverageIncomplete() bool {
	return p.RunDims == 0 || p.UnrunDims > 0 || p.UnreadSources > 0 ||
		len(p.Res.Timeouts) > 0 || len(p.Res.Unsupported) > 0
}

// auditDisplayLimit 首页展示的处置记录条数上限。完整记录始终在日志文件里，
// 这里只挡住「渲染上万条」这种极端情况。
const auditDisplayLimit = 300

func buildPage(res model.ScanResult, stats ioc.Stats) pageData {
	p := pageData{Res: res, Generated: time.Now().Format("2006-01-02 15:04:05"), IOC: stats}
	p.AuditPath = action.AuditLogPath()
	// 读不出来就不展示：审计日志缺失不该让整个仪表盘打不开。
	p.Audit, _ = action.ReadAudit(auditDisplayLimit)
	for _, c := range res.Coverage {
		if c.Ran() {
			p.RunDims++
		} else {
			p.UnrunDims++
		}
	}
	p.UnreadSources = len(res.IncompleteSources())
	risk := func(l model.RiskLevel) bool { return l == model.RiskHigh || l == model.RiskMedium }
	for _, x := range res.Processes {
		if risk(x.RiskLevel) {
			p.Highs = append(p.Highs, highlight{"进程", x.Name, firstNonEmpty(x.Exe, x.Cmdline), string(x.RiskLevel)})
		}
	}
	for _, x := range res.Connections {
		if risk(x.RiskLevel) {
			p.Highs = append(p.Highs, highlight{"网络", x.ProcessName, fmt.Sprintf("%s:%d", x.RemoteAddr, x.RemotePort), string(x.RiskLevel)})
		}
	}
	for _, x := range res.Persistence {
		if risk(x.RiskLevel) {
			p.Highs = append(p.Highs, highlight{"自启", x.Name, x.Command, string(x.RiskLevel)})
		}
	}
	for _, x := range res.Accounts {
		if risk(x.RiskLevel) {
			p.Highs = append(p.Highs, highlight{"账号", x.Username, firstReason(x.RiskReasons), string(x.RiskLevel)})
		}
	}
	for _, x := range res.EventLogs {
		if risk(x.RiskLevel) {
			// 并非所有日志项都来自 Windows 事件日志：USBSTOR 注册表、auditd、wtmp
			// 这些来源没有事件 ID，直接拼会渲染成「0 USB存储接入」。
			// 表格模板里已有 {{if .EventID}} 的处理，这里对齐同样的判断。
			label := x.Category
			if x.EventID != 0 {
				label = strconv.Itoa(x.EventID) + " " + label
			}
			p.Highs = append(p.Highs, highlight{"日志", label, firstReason(x.RiskReasons), string(x.RiskLevel)})
		}
	}
	for _, x := range res.FileTimeline {
		if risk(x.RiskLevel) {
			p.Highs = append(p.Highs, highlight{"文件", x.Name, x.Path, string(x.RiskLevel)})
		}
	}
	for _, x := range res.WebLogs {
		if risk(x.RiskLevel) {
			p.Highs = append(p.Highs, highlight{"Web日志", x.ClientIP, firstReason(x.RiskReasons), string(x.RiskLevel)})
		}
	}
	for _, x := range res.CmdHistory {
		if risk(x.RiskLevel) {
			p.Highs = append(p.Highs, highlight{"命令历史", x.User, x.Command, string(x.RiskLevel)})
		}
	}
	for _, x := range res.Integrity {
		if risk(x.RiskLevel) {
			p.Highs = append(p.Highs, highlight{"完整性", x.Path, firstReason(x.RiskReasons), string(x.RiskLevel)})
		}
	}
	sort.SliceStable(p.Highs, func(i, j int) bool {
		return p.Highs[i].Level == "high" && p.Highs[j].Level != "high"
	})
	return p
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func firstReason(rs []string) string {
	if len(rs) > 0 {
		return rs[0]
	}
	return ""
}

var dashboardTmpl = template.Must(report.AddIntrusionPathTemplate(template.Must(template.New("dash").Funcs(template.FuncMap{
	"join":  func(s []string) string { return strings.Join(s, "；") },
	"label": riskLabel,
	"hsize": humanSize,
	"ts":    unixMilliTime,
	"uts":   unixSecTime,
	"isJVM": memshell.IsJVMProc,
}).Parse(dashboardHTML))))

func riskLabel(l model.RiskLevel) string {
	switch l {
	case model.RiskHigh:
		return "高危"
	case model.RiskMedium:
		return "可疑"
	case model.RiskLow:
		return "关注"
	default:
		return "正常"
	}
}

// humanSize 把字节数格式化为人类可读单位（B/KB/MB/GB…）。
func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + " B"
	}
	div, exp := int64(unit), 0
	for x := n / unit; x >= unit; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

func unixMilliTime(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).Format("2006-01-02 15:04:05")
}

// unixSecTime 把秒级时间戳格式化成与各表格一致的本地时间。
//
// 审计日志里存的是 RFC3339（带时区，便于跨机归档和与系统日志对齐），但界面上换成
// 「2006-01-02 15:04:05」：一是与其他维度的时间列对齐，二是表格的时间范围过滤器按这个格式解析。
func unixSecTime(sec int64) string {
	if sec <= 0 {
		return ""
	}
	return time.Unix(sec, 0).Format("2006-01-02 15:04:05")
}

const scanningHTML = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8">
<meta http-equiv="refresh" content="2"><title>Guardian · 扫描中</title>
<style>body{background:#0f121c;color:#e6e9f0;font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;display:flex;height:100vh;margin:0;align-items:center;justify-content:center;flex-direction:column;gap:16px}
.s{width:42px;height:42px;border:4px solid #2a3147;border-top-color:#38bdf8;border-radius:50%;animation:spin 1s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.ab{background:#1d2435;color:#e6e9f0;border:1px solid #2a3147;border-radius:8px;padding:7px 16px;font-size:13px;cursor:pointer;font-family:inherit}
.ab:hover{border-color:#f87171;color:#fca5a5}
.h{color:#94a3b8;font-size:12px;max-width:540px;text-align:center;line-height:1.8;padding:0 16px}</style></head>
<body><div class="s"></div><div>{{STEP}}（首次扫描需数秒，页面每 2 秒自动刷新）</div>{{ABORT}}</body></html>`

// 「停止」在扫描中页上比在首页更要紧：这里连一份旧结果都没有，页面除了转圈什么
// 都不显示。撞上断连的网络挂载点或超大磁盘时它可以转上几十分钟，而在此之前唯一的
// 出路是去杀进程——那样连已经跑完的十几个维度一起丢掉。
const abortFormHTML = `<form method="post" action="/scan/abort" style="margin:0"><button class="ab" type="submit">■ 停止扫描</button></form>
<div class="h">停止后不再开始新的采集，已采到的部分照常汇总成一份结果，并在覆盖清单里标注哪些维度没查完</div>`

// 措辞要顶住「按了没反应」这个判断：正在跑的片段停不下来（Go 不能强杀 goroutine），
// 用户看到的就是按完之后圈还在转。不预先讲清这一点，他会认定按钮坏了然后去杀进程。
const abortingHTML = `<div class="h">■ 已请求停止：不再开始新的采集片段，正在运行的那一项会跑到自然结束，随后汇总已采集到的部分。<br>这可能还需要十几秒，请不要关掉进程——现在杀进程会把已经采到的结果一起丢掉。</div>`

// scanningPage 渲染「扫描中」页面，并注入当前扫描步骤（来自 collector 进度）。
// aborting 为真时把「停止」按钮换成中断进行中的说明，而不是留一个再点也无用的按钮。
func scanningPage(aborting bool) string {
	step := scan.CurrentProgress()
	if step == "" {
		step = "正在采集主机信息…"
	}
	block := abortFormHTML
	if aborting {
		block = abortingHTML
	}
	out := strings.Replace(scanningHTML, "{{STEP}}", template.HTMLEscapeString(step), 1)
	return strings.Replace(out, "{{ABORT}}", block, 1)
}
