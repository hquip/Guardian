package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"strings"
	"time"

	"guardian/model"
)

type RecoveryReport struct {
	Generated      string                    `json:"generated"`
	Host           model.HostInfo            `json:"host"`
	ScanTime       string                    `json:"scanTime"`
	IncidentLevel  string                    `json:"incidentLevel"`
	Confidence     string                    `json:"confidence"`
	Summary        string                    `json:"summary"`
	Impact         []RecoveryMetric          `json:"impact"`
	RootCauses     []RecoveryFinding         `json:"rootCauses"`
	PriorityAssets []RecoveryFinding         `json:"priorityAssets"`
	Actions        []RecoveryAction          `json:"actions"`
	Phases         []RecoveryPhase           `json:"phases"`
	Evidence       []RecoveryEvidence        `json:"evidence"`
	RestoreMode    string                    `json:"restoreMode"`
	Verification   []string                  `json:"verification"`
	ResidualRisk   []string                  `json:"residualRisk"`
	IOCPreview     []string                  `json:"iocPreview"`
	Stats          model.Summary             `json:"stats"`
	IntrusionPath  *model.IntrusionPathGraph `json:"intrusionPath,omitempty"`
}

type RecoveryMetric struct {
	Name  string `json:"name"`
	Value int    `json:"value"`
	Note  string `json:"note"`
}

type RecoveryFinding struct {
	Title      string `json:"title"`
	Detail     string `json:"detail"`
	Confidence string `json:"confidence"`
}

type RecoveryAction struct {
	Stage  string `json:"stage"`
	Action string `json:"action"`
	Mode   string `json:"mode"`
	Reason string `json:"reason"`
}

type RecoveryPhase struct {
	Name  string   `json:"name"`
	Goal  string   `json:"goal"`
	Steps []string `json:"steps"`
}

type RecoveryEvidence struct {
	Kind   string `json:"kind"`
	Object string `json:"object"`
	Detail string `json:"detail"`
	Risk   string `json:"risk"`
}

// RecoveryJSON 返回智能恢复与溯源报告的结构化 JSON。
func RecoveryJSON(res model.ScanResult) ([]byte, error) {
	return json.MarshalIndent(BuildRecoveryReport(res), "", "  ")
}

// RecoveryHTML 返回自包含的智能恢复与溯源 HTML 报告。
func RecoveryHTML(res model.ScanResult) ([]byte, error) {
	var buf bytes.Buffer
	if err := recoveryTmpl.Execute(&buf, BuildRecoveryReport(res)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func BuildRecoveryReport(res model.ScanResult) RecoveryReport {
	r := RecoveryReport{
		Generated:     time.Now().Format("2006-01-02 15:04:05"),
		Host:          res.Host,
		ScanTime:      res.ScanTime,
		Stats:         res.Summary,
		IntrusionPath: res.IntrusionPath,
	}
	signals := collectRecoverySignals(res)
	r.IncidentLevel = incidentLevel(res, signals)
	r.Confidence = confidence(res, signals)
	r.Summary = recoverySummary(res, signals, r.IncidentLevel)
	r.Impact = recoveryImpact(res)
	r.RootCauses = rootCauseCandidates(res, signals)
	r.PriorityAssets = priorityAssets(res)
	r.Actions = recoveryActions(signals)
	r.Phases = recoveryPhases(signals)
	if res.Industrial != nil && res.Industrial.Detected {
		r.Summary = fmt.Sprintf("本次发现高危 %d 项、可疑 %d 项。工业主机只读保护已启用；请保全证据并通知 OT 运维。", res.Summary.HighCount, res.Summary.MediumCount)
		r.Actions = []RecoveryAction{
			{"立即", "固定日志、项目哈希和网络现场", "只读采集", "保全证据，不改变设备状态"},
			{"立即", "通知 OT 运维并由现场人员核查 PLC 实体钥匙开关位置", "人工核查", "禁止通过 Guardian 隔离网络或结束进程"},
		}
		r.Phases = []RecoveryPhase{
			{"1. 证据固定", "保留现场", []string{"导出 Guardian HTML/JSON 报告；保全 OT 日志和项目哈希。"}},
			{"2. 现场核查", "由 OT 运维决定后续处置", []string{"仅核查实体钥匙开关位置，不切换 PLC 模式。"}},
		}
		r.RestoreMode = "请由 OT 运维按现场安全流程评估恢复"
	}
	r.Evidence = recoveryEvidence(res)
	if r.RestoreMode == "" {
		r.RestoreMode = restoreMode(signals)
	}
	r.Verification = verificationChecklist(signals)
	r.ResidualRisk = residualRisks(signals)
	r.IOCPreview = iocPreview(res)
	return r
}

type recoverySignals struct {
	ransomware bool
	webEntry   bool
	loginEntry bool
	account    bool
	persist    bool
	rootkit    bool
	fileDrop   bool
	c2         bool
	family     bool
}

func collectRecoverySignals(res model.ScanResult) recoverySignals {
	var s recoverySignals
	contains := func(parts ...string) bool {
		text := strings.ToLower(strings.Join(parts, " "))
		for _, kw := range []string{"勒索", "ransom", "encrypt", "shadowcopy", "vssadmin", "wbadmin", "bcdedit"} {
			if strings.Contains(text, kw) {
				return true
			}
		}
		return false
	}
	for _, p := range res.Processes {
		if isRisk(p.RiskLevel) {
			if contains(p.Name, p.Exe, p.Cmdline, strings.Join(p.RiskReasons, " ")) {
				s.ransomware = true
			}
			if p.SHA256 != "" || len(p.RiskReasons) > 0 {
				s.family = true
			}
		}
	}
	for _, c := range res.Connections {
		if isRisk(c.RiskLevel) && c.RemoteAddr != "" {
			s.c2 = true
		}
	}
	for _, p := range res.Persistence {
		if !isRisk(p.RiskLevel) {
			continue
		}
		s.persist = true
		cat := strings.ToLower(p.Category)
		text := strings.ToLower(p.Category + " " + p.Name + " " + p.Command + " " + p.Location + " " + strings.Join(p.RiskReasons, " "))
		if strings.Contains(cat, "webshell") || strings.Contains(text, "webshell") {
			s.webEntry = true
		}
		if strings.Contains(text, "rootkit") || strings.Contains(text, "ld_preload") || strings.Contains(text, "隐藏进程") || strings.Contains(text, "内核") {
			s.rootkit = true
		}
		if contains(text) {
			s.ransomware = true
		}
	}
	for _, a := range res.Accounts {
		if isRisk(a.RiskLevel) {
			s.account = true
			s.loginEntry = true
		}
	}
	for _, e := range res.EventLogs {
		if !isRisk(e.RiskLevel) {
			continue
		}
		text := strings.ToLower(fmt.Sprintf("%d %s %s %s", e.EventID, e.Channel, e.Category, e.Detail))
		if strings.Contains(text, "4625") || strings.Contains(text, "登录") || strings.Contains(text, "rdp") || strings.Contains(text, "爆破") || strings.Contains(text, "7045") {
			s.loginEntry = true
		}
		if contains(text) {
			s.ransomware = true
		}
	}
	for _, f := range res.FileTimeline {
		if isRisk(f.RiskLevel) {
			s.fileDrop = true
			if contains(f.Name, f.Path, strings.Join(f.RiskReasons, " ")) {
				s.ransomware = true
			}
		}
	}
	for _, w := range res.WebLogs {
		if isRisk(w.RiskLevel) {
			s.webEntry = true
		}
	}
	for _, c := range res.CmdHistory {
		if isRisk(c.RiskLevel) && contains(c.Command, strings.Join(c.RiskReasons, " ")) {
			s.ransomware = true
		}
	}
	for _, i := range res.Integrity {
		if isRisk(i.RiskLevel) {
			s.rootkit = true
		}
	}
	if res.Summary.SilverFoxCount > 0 || res.Summary.FamilyCount > 0 {
		s.family = true
	}
	return s
}

func incidentLevel(res model.ScanResult, s recoverySignals) string {
	switch {
	case s.ransomware || s.rootkit || res.Summary.HighCount >= 5:
		return "严重"
	case res.Summary.HighCount > 0 || res.Summary.MediumCount >= 5:
		return "高"
	case res.Summary.MediumCount > 0:
		return "中"
	default:
		return "低"
	}
}

func confidence(res model.ScanResult, s recoverySignals) string {
	score := 0
	if res.Summary.HighCount > 0 {
		score += 2
	}
	if len(res.Timeline) > 0 {
		score++
	}
	if s.webEntry || s.loginEntry || s.account || s.persist || s.fileDrop || s.c2 {
		score += 2
	}
	if s.ransomware || s.rootkit || s.family {
		score++
	}
	switch {
	case score >= 5:
		return "高"
	case score >= 3:
		return "中"
	default:
		return "低"
	}
}

func recoverySummary(res model.ScanResult, s recoverySignals, level string) string {
	var focus []string
	if s.ransomware {
		focus = append(focus, "勒索/加密破坏迹象")
	}
	if s.rootkit {
		focus = append(focus, "系统级篡改或 Rootkit 风险")
	}
	if s.webEntry {
		focus = append(focus, "Web 入侵入口")
	}
	if s.loginEntry {
		focus = append(focus, "远程登录/弱口令入口")
	}
	if s.c2 {
		focus = append(focus, "可疑外联/C2")
	}
	if s.persist {
		focus = append(focus, "持久化残留")
	}
	if len(focus) == 0 {
		focus = append(focus, "暂未发现明确高危攻击链")
	}
	return fmt.Sprintf("本次扫描判定事件等级为%s，发现高危 %d 项、可疑 %d 项。核心关注点：%s。恢复建议遵循“保全证据 -> 隔离遏制 -> 清除入口 -> 从可信备份/镜像恢复 -> 复扫验证”的顺序。",
		level, res.Summary.HighCount, res.Summary.MediumCount, strings.Join(focus, "、"))
}

func recoveryImpact(res model.ScanResult) []RecoveryMetric {
	highNote, networkNote := "需优先隔离、确认或恢复", "建议先封禁或隔离网络"
	if res.Industrial != nil && res.Industrial.Detected {
		highNote, networkNote = "保全证据并由 OT 运维核查", "保留连接记录，不主动隔离"
	}
	return []RecoveryMetric{
		{"高危项", res.Summary.HighCount, highNote},
		{"可疑项", res.Summary.MediumCount, "需人工复核"},
		{"可疑进程", countRiskProcesses(res), "可能仍在运行"},
		{"可疑外联", countRiskConnections(res), networkNote},
		{"持久化项", countRiskPersistence(res), "恢复前必须清理或重建"},
		{"可疑账号", countRiskAccounts(res), "建议重置口令/密钥"},
		{"文件落地", countRiskFiles(res), "用于确定恢复点和样本留存"},
		{"时间线事件", len(res.Timeline), "用于溯源和恢复后验证"},
	}
}

func rootCauseCandidates(res model.ScanResult, s recoverySignals) []RecoveryFinding {
	var out []RecoveryFinding
	add := func(title, detail, conf string) { out = append(out, RecoveryFinding{title, detail, conf}) }
	if s.webEntry {
		add("Web 应用入口", "Webshell、Web 访问日志攻击特征或 Web 根目录可疑文件命中。优先排查上传、命令执行、反序列化、后台弱口令与中间件漏洞。", "高")
	}
	if s.loginEntry {
		add("远程登录/账号失陷", "日志或账号维度出现爆破、RDP/SSH 登录、异常管理员/authorized_keys 等迹象。优先重置相关口令和密钥。", "中-高")
	}
	if s.c2 {
		detail := "检测到可疑远端连接或 IOC 命中 IP。建议封禁远端并在边界设备追踪同源连接。"
		if res.Industrial != nil && res.Industrial.Detected {
			detail = "检测到可疑远端连接或 IOC 命中 IP。保留连接记录并通知 OT 运维。"
		}
		add("外联控制通道", detail, "中")
	}
	if s.persist {
		add("持久化残留", "发现自启、服务、计划任务、注册表、cron/systemd 或其它持久化项。恢复前必须清除或重建系统。", "高")
	}
	if s.rootkit {
		add("系统级篡改", "完整性异常、隐藏进程、内核模块或 LD_PRELOAD 风险提示系统可信度不足。建议离线取证后重装。", "高")
	}
	if s.ransomware {
		add("勒索执行链", "发现勒索、卷影副本删除、恢复禁用或加密破坏相关痕迹。应优先保护备份并从干净恢复点重建。", "高")
	}
	if len(out) == 0 {
		add("根因未明确", "当前扫描未形成明确入口证据。建议扩大日志窗口、导入 IOC、以管理员/root 权限复扫。", "低")
	}
	return out
}

func priorityAssets(res model.ScanResult) []RecoveryFinding {
	var out []RecoveryFinding
	for _, p := range res.Processes {
		if isRisk(p.RiskLevel) {
			out = append(out, RecoveryFinding{"进程: " + p.Name, firstNonEmpty(p.Exe, p.Cmdline), string(p.RiskLevel)})
		}
	}
	for _, f := range res.FileTimeline {
		if isRisk(f.RiskLevel) {
			out = append(out, RecoveryFinding{"文件: " + f.Name, f.Path, string(f.RiskLevel)})
		}
	}
	for _, p := range res.Persistence {
		if isRisk(p.RiskLevel) {
			out = append(out, RecoveryFinding{"持久化: " + p.Name, p.Category + " · " + firstNonEmpty(p.Command, p.Location), string(p.RiskLevel)})
		}
	}
	if len(out) > 12 {
		out = out[:12]
	}
	return out
}

func recoveryActions(s recoverySignals) []RecoveryAction {
	actions := []RecoveryAction{
		{"立即", "固定证据包、导出完整 JSON/HTML/IOC，保留日志和样本哈希", "可自动执行", "恢复前保全证据，避免覆盖攻击痕迹"},
		{"立即", "隔离受影响主机或迁入恢复 VLAN，阻断横向移动和外传", "需人工确认", "网络隔离可能中断远程连接和业务访问"},
		{"立即", "封禁报告中的高危外联 IP 和攻击来源 IP", "需人工确认", "防止 C2 回连、二次加密和继续投递"},
	}
	if s.account || s.loginEntry {
		actions = append(actions, RecoveryAction{"遏制", "禁用可疑账号、重置管理员/服务账号/SSH 密钥/API Key", "需人工确认", "账号失陷会导致恢复后再次入侵"})
	}
	if s.persist {
		actions = append(actions, RecoveryAction{"清除", "清理自启服务、计划任务、注册表、cron/systemd、Webshell 等持久化点", "需人工确认", "清除前需保存样本和配置证据"})
	}
	if s.ransomware || s.rootkit {
		actions = append(actions, RecoveryAction{"恢复", "从可信镜像重装系统，并从离线/不可变备份恢复业务数据", "需要备份系统支持", "系统可信度不足，原地清理风险高"})
	} else {
		actions = append(actions, RecoveryAction{"恢复", "优先从干净快照恢复关键服务；若仅单点落地文件，可隔离后复扫验证", "需要备份系统支持", "缩短恢复时间并降低残留风险"})
	}
	actions = append(actions,
		RecoveryAction{"加固", "补丁修复入口漏洞，关闭不必要的 RDP/SMB/公网管理面，启用 MFA 和最小权限", "半自动", "消除再次入侵路径"},
		RecoveryAction{"验证", "恢复后再次全量扫描，对比 IOC、时间线和高危项是否清零", "可自动执行", "确认无复燃和残留"},
	)
	return actions
}

func recoveryPhases(s recoverySignals) []RecoveryPhase {
	restore := []string{
		"按业务优先级选择恢复对象：身份系统、数据库、核心应用、文件共享、边缘服务。",
		"使用离线、不可变、已验证的备份或虚拟机快照，不要从仍暴露在生产网的备份直接恢复。",
		"恢复到隔离网络中先验证，再逐步放回生产网络。",
	}
	if s.ransomware || s.rootkit {
		restore = append(restore, "存在勒索或系统级篡改迹象时，优先重装系统后恢复数据，不建议原地清理后直接上线。")
	}
	return []RecoveryPhase{
		{"0. 证据固定", "保留可用于追责和根因分析的现场", []string{"导出 Guardian HTML/JSON/IOC 报告。", "采集事件日志、Web 日志、注册表/计划任务/服务、可疑样本和内存证据。", "记录当前时间、操作人、网络状态和受影响业务。"}},
		{"1. 遏制隔离", "阻断攻击者继续控制和扩散", []string{"隔离受影响主机/网段。", "封禁高危外联 IP 和攻击来源 IP。", "暂停共享目录、RDP/SSH/VPN 等高风险入口，保护备份系统。"}},
		{"2. 根因清除", "去掉再次入侵和恢复后复燃的触发点", []string{"清理 Webshell、计划任务、服务、自启项、恶意账号和授权密钥。", "修复漏洞、弱口令、暴露服务和错误配置。", "轮换管理员、服务账号、数据库、云 API 与备份系统凭据。"}},
		{"3. 业务恢复", "从可信恢复点恢复服务", restore},
		{"4. 复扫监控", "确认恢复环境干净并持续观察", []string{"恢复后再次运行 Guardian 全量扫描。", "导入本次 IOC 到其它主机横向排查。", "至少 24-72 小时监控新增进程、外联、账号变化和日志清除事件。"}},
	}
}

func recoveryEvidence(res model.ScanResult) []RecoveryEvidence {
	var out []RecoveryEvidence
	add := func(kind, object, detail string, risk model.RiskLevel) {
		if len(out) < 40 {
			out = append(out, RecoveryEvidence{kind, object, detail, string(risk)})
		}
	}
	for _, p := range res.Processes {
		if isRisk(p.RiskLevel) {
			add("进程", fmt.Sprintf("%s pid=%d", p.Name, p.PID), firstNonEmpty(p.Exe, strings.Join(p.RiskReasons, "；")), p.RiskLevel)
		}
	}
	for _, c := range res.Connections {
		if isRisk(c.RiskLevel) {
			add("网络", fmt.Sprintf("%s:%d", c.RemoteAddr, c.RemotePort), c.ProcessName+" "+strings.Join(c.RiskReasons, "；"), c.RiskLevel)
		}
	}
	for _, p := range res.Persistence {
		if isRisk(p.RiskLevel) {
			add("持久化", p.Category+" "+p.Name, firstNonEmpty(p.Command, p.Location)+" "+strings.Join(p.RiskReasons, "；"), p.RiskLevel)
		}
	}
	for _, f := range res.FileTimeline {
		if isRisk(f.RiskLevel) {
			add("文件", f.Name, f.Path+" "+strings.Join(f.RiskReasons, "；"), f.RiskLevel)
		}
	}
	for _, e := range res.EventLogs {
		if isRisk(e.RiskLevel) {
			add("日志", fmt.Sprintf("%s/%d", e.Channel, e.EventID), e.Category+" "+e.Detail, e.RiskLevel)
		}
	}
	if res.Industrial != nil {
		for _, finding := range res.Industrial.Findings {
			if isRisk(finding.RiskLevel) {
				add(model.DimIndustrial, finding.Target, finding.Category+" "+finding.Detail, finding.RiskLevel)
			}
		}
	}
	return out
}

func restoreMode(s recoverySignals) string {
	switch {
	case s.ransomware && s.rootkit:
		return "重装系统 + 离线/不可变备份恢复数据"
	case s.ransomware:
		return "从干净恢复点/不可变备份恢复，恢复前保护备份并验证样本时间线"
	case s.rootkit:
		return "离线取证后重装系统，不建议原地清理"
	case s.persist || s.account:
		return "清除持久化和轮换凭据后，从干净快照恢复关键服务"
	default:
		return "隔离可疑项后复扫；若业务异常，从最近干净快照恢复"
	}
}

func verificationChecklist(s recoverySignals) []string {
	v := []string{
		"Guardian 复扫后高危项为 0，新增可疑进程/外联为 0。",
		"本次导出的 IOC 在其它主机横向排查无新增命中，或新增命中已隔离。",
		"管理员、服务账号、VPN、SSH、数据库和备份系统凭据已轮换。",
		"恢复环境补丁已更新，公网暴露入口已收敛。",
		"备份恢复点通过只读挂载或沙箱验证，未包含 Webshell、后门或加密后文件。",
	}
	if s.webEntry {
		v = append(v, "Web 根目录和中间件目录复扫无 Webshell，访问日志不再出现同源攻击路径。")
	}
	if s.loginEntry {
		v = append(v, "登录失败爆破源已封禁，RDP/SSH/VPN 启用 MFA 或仅允许白名单来源。")
	}
	return v
}

func residualRisks(s recoverySignals) []string {
	var r []string
	if s.ransomware {
		r = append(r, "备份可恢复不等于数据未泄露，仍需评估敏感数据外传风险。")
	}
	if s.rootkit {
		r = append(r, "系统级篡改会降低原机可信度，原地清理后的残留风险较高。")
	}
	if s.account || s.loginEntry {
		r = append(r, "凭据可能已被复用到其它系统，必须横向排查同账号登录。")
	}
	if s.webEntry {
		r = append(r, "入口漏洞若未修复，恢复后可能再次被上传 Webshell。")
	}
	if len(r) == 0 {
		r = append(r, "当前证据有限，建议扩大日志窗口并以管理员/root 权限复扫。")
	}
	return r
}

func iocPreview(res model.ScanResult) []string {
	lines := strings.Split(string(IOCText(res)), "\n")
	var out []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
		if len(out) >= 20 {
			break
		}
	}
	return out
}

func countRiskProcesses(res model.ScanResult) int { return countByRiskProcess(res.Processes) }
func countRiskConnections(res model.ScanResult) int {
	return countByRiskConnection(res.Connections)
}
func countRiskPersistence(res model.ScanResult) int {
	return countByRiskPersistence(res.Persistence)
}
func countRiskAccounts(res model.ScanResult) int { return countByRiskAccount(res.Accounts) }
func countRiskFiles(res model.ScanResult) int    { return countByRiskFiles(res.FileTimeline) }
func countByRiskProcess(v []model.ProcessInfo) int {
	n := 0
	for _, x := range v {
		if isRisk(x.RiskLevel) {
			n++
		}
	}
	return n
}
func countByRiskConnection(v []model.Connection) int {
	n := 0
	for _, x := range v {
		if isRisk(x.RiskLevel) {
			n++
		}
	}
	return n
}
func countByRiskPersistence(v []model.PersistenceItem) int {
	n := 0
	for _, x := range v {
		if isRisk(x.RiskLevel) {
			n++
		}
	}
	return n
}
func countByRiskAccount(v []model.AccountItem) int {
	n := 0
	for _, x := range v {
		if isRisk(x.RiskLevel) {
			n++
		}
	}
	return n
}
func countByRiskFiles(v []model.FileTimelineItem) int {
	n := 0
	for _, x := range v {
		if isRisk(x.RiskLevel) {
			n++
		}
	}
	return n
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

var recoveryTmpl = template.Must(AddIntrusionPathTemplate(template.Must(template.New("recovery").Funcs(template.FuncMap{
	"join": func(s []string) string { return strings.Join(s, "；") },
}).Parse(recoveryHTML))))

const recoveryHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<title>Guardian AI 快速恢复与溯源报告 · {{.Host.Hostname}}</title>
<style>
  :root{--bg:#0f121c;--elev:#161b29;--elev2:#1d2435;--border:#2a3147;--text:#e6e9f0;--dim:#94a3b8;--high:#f87171;--medium:#fbbf24;--ok:#34d399;--accent:#38bdf8;}
  *{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;font-size:13px;padding:28px}
  h1{font-size:24px;margin:0 0 6px}h2{font-size:16px;margin:26px 0 10px;border-left:3px solid var(--accent);padding-left:9px}
  .sub{color:var(--dim);line-height:1.6}.hero{background:linear-gradient(135deg,#161b29,#1d2435);border:1px solid var(--border);border-radius:10px;padding:18px;margin:18px 0}
  .level{display:inline-block;padding:4px 10px;border-radius:999px;background:rgba(248,113,113,.16);border:1px solid rgba(248,113,113,.48);color:var(--high);font-weight:700}
  .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin-top:14px}.card{background:var(--elev);border:1px solid var(--border);border-radius:8px;padding:12px}.num{font-size:24px;font-weight:700}.lbl{color:var(--dim);font-size:12px}
  table{width:100%;border-collapse:collapse;background:var(--elev);border:1px solid var(--border);border-radius:8px;overflow:hidden}th,td{padding:8px 10px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top;word-break:break-word}th{background:var(--elev2);color:var(--dim)}
  .mono{font-family:"Cascadia Code","Consolas",monospace;font-size:12px}.pill{display:inline-block;padding:2px 8px;border-radius:999px;border:1px solid var(--border);color:var(--dim)}.auto{color:var(--ok)}.confirm{color:var(--medium)}.external{color:var(--accent)}
  ol,ul{line-height:1.8}.phase{background:var(--elev);border:1px solid var(--border);border-radius:8px;padding:12px;margin-bottom:10px}.phase h3{margin:0 0 4px;font-size:14px}.phase p{margin:0;color:var(--dim)}
  footer{margin-top:30px;color:var(--dim);font-size:11px;border-top:1px solid var(--border);padding-top:12px}
</style>
</head>
<body>
<h1>Guardian AI 快速恢复与溯源报告</h1>
<div class="sub">主机 <b>{{.Host.Hostname}}</b> · {{.Host.Platform}} {{.Host.PlatformVer}}（{{.Host.KernelArch}}）<br>扫描时间 {{.ScanTime}} · 报告生成 {{.Generated}}</div>

<div class="hero">
  <div class="level">事件等级：{{.IncidentLevel}} · 置信度：{{.Confidence}}</div>
  <p style="line-height:1.75">{{.Summary}}</p>
  <p><b>推荐恢复模式：</b>{{.RestoreMode}}</p>
</div>

<div class="cards">{{range .Impact}}<div class="card"><div class="num">{{.Value}}</div><div class="lbl">{{.Name}}</div><div class="sub">{{.Note}}</div></div>{{end}}</div>

{{template "intrusionPath" .IntrusionPath}}
<h2>根因候选</h2>
<table><thead><tr><th>候选</th><th>依据</th><th>置信度</th></tr></thead><tbody>{{range .RootCauses}}<tr><td>{{.Title}}</td><td>{{.Detail}}</td><td><span class="pill">{{.Confidence}}</span></td></tr>{{end}}</tbody></table>

<h2>优先处置对象</h2>
{{if .PriorityAssets}}<table><thead><tr><th>对象</th><th>详情</th><th>风险</th></tr></thead><tbody>{{range .PriorityAssets}}<tr><td>{{.Title}}</td><td class="mono">{{.Detail}}</td><td><span class="pill">{{.Confidence}}</span></td></tr>{{end}}</tbody></table>{{else}}<p class="sub">未形成明确优先处置对象。</p>{{end}}

<h2>自动化动作建议</h2>
<table><thead><tr><th>阶段</th><th>动作</th><th>执行方式</th><th>原因</th></tr></thead><tbody>{{range .Actions}}<tr><td>{{.Stage}}</td><td>{{.Action}}</td><td>{{.Mode}}</td><td>{{.Reason}}</td></tr>{{end}}</tbody></table>

<h2>恢复流程</h2>
{{range .Phases}}<div class="phase"><h3>{{.Name}}</h3><p>{{.Goal}}</p><ol>{{range .Steps}}<li>{{.}}</li>{{end}}</ol></div>{{end}}

<h2>关键证据</h2>
{{if .Evidence}}<table><thead><tr><th>类型</th><th>对象</th><th>详情</th><th>风险</th></tr></thead><tbody>{{range .Evidence}}<tr><td>{{.Kind}}</td><td>{{.Object}}</td><td class="mono">{{.Detail}}</td><td>{{.Risk}}</td></tr>{{end}}</tbody></table>{{else}}<p class="sub">未发现高危/可疑证据。</p>{{end}}

<h2>恢复后验证</h2>
<ol>{{range .Verification}}<li>{{.}}</li>{{end}}</ol>

<h2>残余风险</h2>
<ul>{{range .ResidualRisk}}<li>{{.}}</li>{{end}}</ul>

<h2>IOC 预览</h2>
{{if .IOCPreview}}<pre class="mono" style="background:#161b29;border:1px solid #2a3147;border-radius:8px;padding:12px;white-space:pre-wrap">{{range .IOCPreview}}{{.}}
{{end}}</pre>{{else}}<p class="sub">暂无可导出的高危 IOC。</p>{{end}}

<footer>本报告是基于 Guardian 扫描结果生成的智能恢复计划。破坏性动作和备份恢复需由授权人员确认后执行。</footer>
</body>
</html>`
