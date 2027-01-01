// Package recovery implements guarded recovery orchestration for Windows/Linux.
//
// It deliberately separates three layers:
//   - plan: derive recovery priorities from a Guardian scan
//   - script: generate OS-native runbooks/scripts for restore and hardening
//   - execute: run only explicitly confirmed containment actions
package recovery

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"text/template"
	"time"

	"guardian/action"
	"guardian/model"
	"guardian/report"
)

const ConfirmToken = "I_UNDERSTAND_RECOVERY_RISK"

type Options struct {
	OS            string `json:"os"`
	Stage         string `json:"stage"`
	Provider      string `json:"provider"`
	BackupSource  string `json:"backupSource"`
	RestoreTarget string `json:"restoreTarget"`
	GuardianPath  string `json:"guardianPath"`
	WorkDir       string `json:"workDir"`
	HostsFile     string `json:"hostsFile"`
	BaselinePath  string `json:"baselinePath,omitempty"`
}

type Plan struct {
	OTGuard       bool            `json:"otGuard,omitempty"`
	Generated     string          `json:"generated"`
	Host          model.HostInfo  `json:"host"`
	OS            string          `json:"os"`
	IncidentLevel string          `json:"incidentLevel"`
	Confidence    string          `json:"confidence"`
	RestoreMode   string          `json:"restoreMode"`
	Provider      string          `json:"provider"`
	BackupSource  string          `json:"backupSource,omitempty"`
	RestoreTarget string          `json:"restoreTarget,omitempty"`
	BaselinePath  string          `json:"baselinePath,omitempty"`
	GuardianPath  string          `json:"guardianPath"`
	WorkDir       string          `json:"workDir"`
	ProviderSteps []string        `json:"providerSteps"`
	Capabilities  []Capability    `json:"capabilities"`
	Actions       []PlannedAction `json:"actions"`
	Hosts         []HostTarget    `json:"hosts,omitempty"`
	IOC           []string        `json:"ioc,omitempty"`
}

type Capability struct {
	Name      string `json:"name"`
	Found     bool   `json:"found"`
	Command   string `json:"command,omitempty"`
	Notes     string `json:"notes,omitempty"`
	Supported bool   `json:"supported"`
}

type PlannedAction struct {
	Stage     string `json:"stage"`
	Name      string `json:"name"`
	Mode      string `json:"mode"`
	Command   string `json:"command,omitempty"`
	Risk      string `json:"risk"`
	Reason    string `json:"reason"`
	Supported bool   `json:"supported"`
}

type HostTarget struct {
	Name     string `json:"name"`
	Address  string `json:"address"`
	OS       string `json:"os"`
	Role     string `json:"role,omitempty"`
	Priority int    `json:"priority,omitempty"`
	Provider string `json:"provider,omitempty"`
	BackupID string `json:"backupId,omitempty"`
	Status   string `json:"status,omitempty"`
}

type ExecutionResult struct {
	Stage   string   `json:"stage"`
	DryRun  bool     `json:"dryRun"`
	Actions []string `json:"actions"`
	Errors  []string `json:"errors,omitempty"`
}

func BuildPlan(res model.ScanResult, opt Options) Plan {
	if opt.OS == "" {
		opt.OS = runtime.GOOS
	}
	if opt.GuardianPath == "" {
		opt.GuardianPath = "guardian"
	}
	if opt.WorkDir == "" {
		opt.WorkDir = defaultWorkDir()
	}
	if opt.Provider == "" {
		opt.Provider = "auto"
	}
	rr := report.BuildRecoveryReport(res)
	plan := Plan{
		OTGuard:       res.Industrial != nil && res.Industrial.Detected,
		Generated:     time.Now().Format(time.RFC3339),
		Host:          res.Host,
		OS:            strings.ToLower(opt.OS),
		IncidentLevel: rr.IncidentLevel,
		Confidence:    rr.Confidence,
		RestoreMode:   rr.RestoreMode,
		Provider:      opt.Provider,
		BackupSource:  opt.BackupSource,
		RestoreTarget: opt.RestoreTarget,
		GuardianPath:  opt.GuardianPath,
		WorkDir:       opt.WorkDir,
		ProviderSteps: providerSteps(opt),
		Capabilities:  DetectCapabilities(strings.ToLower(opt.OS)),
		IOC:           firstIOCs(res, 30),
	}
	if plan.OS == "linux" || plan.OS == "windows" {
		plan.BaselinePath = opt.BaselinePath
	}
	plan.Actions = plannedActions(res, plan)
	if opt.HostsFile != "" {
		hosts, err := LoadHosts(opt.HostsFile)
		if err == nil {
			plan.Hosts = hosts
		} else {
			plan.Actions = append(plan.Actions, PlannedAction{
				Stage: "batch", Name: "读取批量主机清单失败", Mode: "manual", Risk: "low",
				Reason: err.Error(), Supported: false,
			})
		}
	}
	return plan
}

func DetectCapabilities(goos string) []Capability {
	if goos == "" {
		goos = runtime.GOOS
	}
	var names []string
	switch strings.ToLower(goos) {
	case "windows":
		names = []string{"powershell", "wbadmin", "vssadmin", "netsh", "schtasks", "sc", "wevtutil", "veeamconfig", "Veeam.Backup.PowerShell"}
	default:
		names = []string{"sh", "systemctl", "iptables", "firewall-cmd", "restic", "borg", "rsync", "timeshift", "snapper", "apt-get", "dnf", "yum", "journalctl", "veeamconfig", "qm", "xe", "govc"}
	}
	out := make([]Capability, 0, len(names))
	for _, name := range names {
		path, err := exec.LookPath(name)
		out = append(out, Capability{
			Name:      name,
			Found:     err == nil,
			Command:   path,
			Supported: true,
			Notes:     capabilityNote(name),
		})
	}
	return out
}

func LoadHosts(path string) ([]HostTarget, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var hosts []HostTarget
	if err := json.Unmarshal(data, &hosts); err != nil {
		return nil, err
	}
	for i := range hosts {
		if strings.TrimSpace(hosts[i].Name) == "" {
			hosts[i].Name = hosts[i].Address
		}
		if hosts[i].Priority == 0 {
			hosts[i].Priority = 50
		}
	}
	sort.SliceStable(hosts, func(i, j int) bool { return hosts[i].Priority < hosts[j].Priority })
	return hosts, nil
}

func PlanJSON(plan Plan) ([]byte, error) {
	return json.MarshalIndent(plan, "", "  ")
}

func GenerateScript(plan Plan) ([]byte, string, error) {
	var name string
	var tmpl string
	switch strings.ToLower(plan.OS) {
	case "windows":
		name = "guardian-recovery.ps1"
		tmpl = windowsScript
	default:
		name = "guardian-recovery.sh"
		tmpl = linuxScript
	}
	t, err := template.New("script").Funcs(template.FuncMap{
		"quote":   shellQuote,
		"psq":     psQuote,
		"comment": scriptComment,
	}).Parse(tmpl)
	if err != nil {
		return nil, "", err
	}
	var buf bytes.Buffer
	if name == "guardian-recovery.ps1" {
		buf.WriteString("\xEF\xBB\xBF")
	}
	if err := t.Execute(&buf, plan); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), name, nil
}

func WriteArtifacts(plan Plan, dir string) ([]string, error) {
	if dir == "" {
		dir = plan.WorkDir
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var paths []string
	j, err := PlanJSON(plan)
	if err != nil {
		return nil, err
	}
	jsonPath := filepath.Join(dir, "guardian-recovery-plan.json")
	if err := os.WriteFile(jsonPath, j, 0o600); err != nil {
		return nil, err
	}
	paths = append(paths, jsonPath)
	script, name, err := GenerateScript(plan)
	if err != nil {
		return nil, err
	}
	mode := os.FileMode(0o600)
	if !strings.HasSuffix(name, ".ps1") {
		mode = 0o700
	}
	scriptPath := filepath.Join(dir, name)
	if err := os.WriteFile(scriptPath, script, mode); err != nil {
		return nil, err
	}
	paths = append(paths, scriptPath)
	if len(plan.Hosts) > 0 {
		runbook := batchRunbook(plan)
		runbookPath := filepath.Join(dir, "guardian-batch-runbook.md")
		if err := os.WriteFile(runbookPath, []byte(runbook), 0o600); err != nil {
			return nil, err
		}
		paths = append(paths, runbookPath)
	}
	return paths, nil
}

func ExecuteStage(plan Plan, stage, confirm string) ExecutionResult {
	res := ExecutionResult{Stage: stage}
	if confirm != ConfirmToken {
		res.DryRun = true
		res.Actions = append(res.Actions, "未执行：需要确认令牌 "+ConfirmToken)
		for _, a := range plan.Actions {
			if stage == "" || a.Stage == stage {
				res.Actions = append(res.Actions, a.Name+" ["+a.Mode+"]")
			}
		}
		return res
	}
	switch stage {
	case "contain":
		if plan.OTGuard {
			res.Errors = append(res.Errors, "工业主机只读保护（read-only OT guardrail）：禁止网络隔离和结束进程")
			return res
		}
		if guarded, reason := action.IsOTGuardEnabled(); guarded {
			res.Errors = append(res.Errors, "工业主机只读保护（read-only OT guardrail）：禁止网络隔离和结束进程: "+reason)
			return res
		}
		runContainment(plan, &res)
	default:
		res.Errors = append(res.Errors, "当前仅支持执行 contain 阶段；restore/reinstall/batch 已生成脚本和运行表，需在备份/装机平台确认后执行")
	}
	return res
}

func plannedActions(scan model.ScanResult, plan Plan) []PlannedAction {
	var out []PlannedAction
	add := func(stage, name, mode, command, risk, reason string, supported bool) {
		out = append(out, PlannedAction{stage, name, mode, command, risk, reason, supported})
	}
	add("preserve", "导出 Guardian 证据包", "automatic", plan.GuardianPath+" -evidence auto", "low", "恢复前固定日志、配置和哈希清单", true)
	add("preserve", "导出完整扫描 JSON", "automatic", plan.GuardianPath+" -json > guardian-scan.json", "low", "用于复盘、审计和二次分析", true)
	if plan.OTGuard {
		add("contain", "通知 OT 运维、保全证据并由现场人员核查 PLC 实体钥匙开关位置", "manual", "", "low", "工业主机只读保护：不执行网络隔离或结束进程，不改变 PLC 状态", true)
	} else {
		add("contain", "隔离主机网络", "confirmed", "guardian web /action/isolate 或 recovery execute contain", "high", "阻断 C2、横向移动和外传", true)
		for _, ip := range riskIPs(scan) {
			add("contain", "封禁 IP "+ip, "confirmed", "ban "+ip, "medium", "来自高危外联或 Web 攻击来源", true)
		}
		for _, user := range riskUsers(scan) {
			add("contain", "禁用可疑账号 "+user, "confirmed", "disable-user "+user, "medium", "防止凭据继续被使用", true)
		}
	}
	add("clean", "清理持久化和可疑落地文件", "manual-review", "see Guardian risk tables", "high", "清理前必须保留样本和原始配置", true)
	switch strings.ToLower(plan.OS) {
	case "windows":
		add("restore", "枚举 VSS / Windows Server Backup", "automatic", "vssadmin list shadows; wbadmin get versions", "low", "定位可用恢复点", true)
		add("restore", "从 Windows Server Backup 恢复", "confirmed-external", "wbadmin start recovery ...", "high", "需要选择干净版本和目标卷", true)
		add("reinstall", "生成 Windows 重装/裸机恢复步骤", "manual-console", "Windows Setup / WDS / MDT / Autopilot", "critical", "运行中系统无法安全自我重装", true)
	default:
		add("restore", "枚举 Linux 备份/快照工具", "automatic", "restic snapshots / borg list / timeshift --list / snapper list", "low", "定位可用恢复点", true)
		add("restore", "从 restic/borg/rsync/timeshift/snapper 恢复", "confirmed-external", "see generated script", "high", "需要确认仓库、快照 ID 和恢复目录", true)
		add("reinstall", "生成 Linux 重装后恢复脚本", "manual-console", "PXE/镜像重装后运行恢复脚本", "critical", "系统级篡改或勒索后建议重装再恢复数据", true)
	}
	if plan.BaselinePath != "" {
		command := shellQuote(plan.GuardianPath) + " -recover-baseline " + shellQuote(plan.BaselinePath)
		if plan.OS == "windows" {
			command = "& " + psQuote(plan.GuardianPath) + " -recover-baseline " + psQuote(plan.BaselinePath)
		}
		add("verify", "使用干净基线复核恢复结果", "post-restore", command, "low", "恢复并启动目标主机后复扫，检查指纹漂移和剩余高危项", true)
	}
	if plan.Provider != "auto" {
		add("provider", "备份平台适配: "+plan.Provider, "confirmed-external", "see providerSteps", "high", "平台凭据、恢复点和目标需要在备份/虚拟化平台确认", true)
	}
	if len(plan.Hosts) > 0 {
		add("batch", "生成多主机恢复运行表", "automatic", "guardian-batch-runbook.md", "medium", "按优先级逐台隔离、恢复、复扫", true)
	}
	return out
}

// runContainment 执行遏制阶段的处置动作。
//
// 每个动作都过 action.Do 留审计。这条路径比 Web 端逐个点更需要留痕：它一次调用就可能隔离
// 整机网络、批量封禁 IP、批量禁用账号，事后「业务为什么连不上了」只能靠这份日志回答。
// origin 统一标成 recovery-contain，与 Web 端的手工处置区分开。
func runContainment(plan Plan, res *ExecutionResult) {
	const origin = "recovery-contain"
	if err := action.Do("网络隔离", "本机", origin, action.IsolateHost); err != nil {
		res.Errors = append(res.Errors, "网络隔离失败: "+err.Error())
		if errors.Is(err, action.ErrOTGuard) {
			return
		}
	} else {
		res.Actions = append(res.Actions, "已执行网络隔离")
	}
	for _, a := range plan.Actions {
		if !strings.HasPrefix(a.Command, "ban ") {
			continue
		}
		ip := strings.TrimSpace(strings.TrimPrefix(a.Command, "ban "))
		if net.ParseIP(ip) == nil {
			continue
		}
		if err := action.Do("封禁 IP", "ip="+ip, origin, func() error { return action.BanIP(ip) }); err != nil {
			res.Errors = append(res.Errors, "封禁 IP "+ip+" 失败: "+err.Error())
		} else {
			res.Actions = append(res.Actions, "已封禁 IP "+ip)
		}
	}
	for _, a := range plan.Actions {
		if !strings.HasPrefix(a.Command, "disable-user ") {
			continue
		}
		user := strings.TrimSpace(strings.TrimPrefix(a.Command, "disable-user "))
		if err := action.Do("禁用账号", "user="+user, origin, func() error { return action.DisableAccount(user) }); err != nil {
			res.Errors = append(res.Errors, "禁用账号 "+user+" 失败: "+err.Error())
		} else {
			res.Actions = append(res.Actions, "已禁用账号 "+user)
		}
	}
}

func riskIPs(scan model.ScanResult) []string {
	seen := map[string]bool{}
	add := func(ip string) {
		if net.ParseIP(ip) != nil {
			seen[ip] = true
		}
	}
	for _, c := range scan.Connections {
		if isRisk(c.RiskLevel) {
			add(c.RemoteAddr)
		}
	}
	for _, w := range scan.WebLogs {
		if isRisk(w.RiskLevel) {
			add(w.ClientIP)
		}
	}
	out := make([]string, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

func riskUsers(scan model.ScanResult) []string {
	seen := map[string]bool{}
	for _, a := range scan.Accounts {
		if isRisk(a.RiskLevel) && a.Username != "" && a.Username != "root" && a.Username != "Administrator" {
			seen[a.Username] = true
		}
	}
	out := make([]string, 0, len(seen))
	for u := range seen {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

func firstIOCs(scan model.ScanResult, max int) []string {
	lines := strings.Split(string(report.IOCText(scan)), "\n")
	var out []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
		if len(out) >= max {
			break
		}
	}
	return out
}

func isRisk(level model.RiskLevel) bool {
	return level == model.RiskHigh || level == model.RiskMedium
}

func defaultWorkDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "guardian-recovery"
	}
	return filepath.Join(home, "Guardian-Recovery")
}

func capabilityNote(name string) string {
	switch name {
	case "wbadmin":
		return "Windows Server Backup restore/list support"
	case "vssadmin":
		return "VSS shadow copy inventory"
	case "restic", "borg":
		return "backup repository restore connector"
	case "timeshift", "snapper":
		return "Linux snapshot rollback connector"
	case "rsync":
		return "file-level restore connector"
	case "systemctl", "sc", "schtasks":
		return "service/task recovery and cleanup"
	case "veeamconfig", "Veeam.Backup.PowerShell":
		return "Veeam backup restore connector"
	case "qm":
		return "Proxmox VM snapshot/restore connector"
	case "govc":
		return "VMware vSphere restore connector"
	default:
		return ""
	}
}

func providerSteps(opt Options) []string {
	p := strings.ToLower(strings.TrimSpace(opt.Provider))
	if p == "" || p == "auto" {
		return []string{
			"自动探测本机可用工具：Windows 使用 VSS/wbadmin；Linux 使用 restic/borg/rsync/timeshift/snapper。",
			"若使用 Veeam/VMware/Hyper-V/Proxmox/云快照，请通过 -recover-provider 指定平台并填写 -backup-source / -restore-target。",
		}
	}
	source := opt.BackupSource
	if source == "" {
		source = "<backup-source-or-snapshot-id>"
	}
	target := opt.RestoreTarget
	if target == "" {
		target = "<restore-target>"
	}
	switch p {
	case "wbadmin":
		return []string{
			"wbadmin get versions",
			"wbadmin start recovery -version:" + source + " -itemType:File -items:<items> -recoveryTarget:" + target,
		}
	case "vss":
		return []string{
			"vssadmin list shadows",
			"使用 mklink /d 或 robocopy 从 \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopyN\\ 复制干净文件到 " + target,
		}
	case "restic":
		return []string{
			"export RESTIC_REPOSITORY=" + source,
			"restic snapshots",
			"restic restore <snapshot-id> --target " + target,
		}
	case "borg":
		return []string{
			"export BORG_REPO=" + source,
			"borg list",
			"borg extract ::<archive> --target " + target,
		}
	case "rsync":
		return []string{"rsync -aHAX --numeric-ids " + source + "/ " + target + "/"}
	case "timeshift":
		return []string{"timeshift --list", "timeshift --restore --snapshot '" + source + "' --target " + target}
	case "snapper":
		return []string{"snapper list", "snapper rollback " + source}
	case "veeam":
		return []string{
			"Veeam: 在控制台选择已验证的干净 Restore Point。",
			"Windows 可用 Veeam PowerShell 执行 Start-VBRRestoreVM / Start-VBRWindowsFileRestore。",
			"Linux Agent 可用 veeamconfig backup list / veeamconfig session list 确认可用恢复点。",
		}
	case "vmware":
		return []string{
			"govc snapshot.tree -vm " + target,
			"govc snapshot.revert -vm " + target + " " + source,
			"建议先克隆到隔离网络验证，再替换生产实例。",
		}
	case "hyperv":
		return []string{
			"Get-VMSnapshot -VMName " + target,
			"Restore-VMSnapshot -VMName " + target + " -Name " + source + " -Confirm:$true",
		}
	case "proxmox":
		return []string{
			"qm listsnapshot " + target,
			"qm rollback " + target + " " + source,
			"恢复后将 VM 放在隔离 VLAN 复扫。",
		}
	case "cloud":
		return []string{
			"在云控制台选择干净快照/镜像：" + source,
			"新建隔离网络实例并挂载恢复盘：" + target,
			"完成复扫后再切换负载均衡/弹性 IP。",
		}
	default:
		return []string{"未知 provider " + opt.Provider + "；请使用 auto|wbadmin|vss|restic|borg|rsync|timeshift|snapper|veeam|vmware|hyperv|proxmox|cloud"}
	}
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func psQuote(s string) string {
	return "'" + psSingleQuotes.Replace(s) + "'"
}

var psSingleQuotes = strings.NewReplacer("'", "''", "‘", "‘‘", "’", "’’", "‚", "‚‚", "‛", "‛‛")

func scriptComment(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '\r', '\n':
			return ' '
		}
		return r
	}, s)
}

func batchRunbook(plan Plan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Guardian 批量恢复运行表\n\n生成时间: %s\n\n", plan.Generated)
	b.WriteString("|优先级|主机|地址|系统|角色|备份/快照|建议动作|\n|---:|---|---|---|---|---|---|\n")
	next := "隔离 -> 恢复到隔离网 -> Guardian 复扫 -> 放回生产"
	if plan.OTGuard {
		next = "通知 OT 运维 -> 保全证据 -> 核查 PLC 实体钥匙开关位置"
	}
	for _, h := range plan.Hosts {
		provider := h.Provider
		if provider == "" {
			provider = plan.Provider
		}
		backup := h.BackupID
		if backup == "" {
			backup = "待确认"
		}
		fmt.Fprintf(&b, "|%d|%s|%s|%s|%s|%s:%s|%s|\n",
			h.Priority, h.Name, h.Address, h.OS, h.Role, provider, backup, next)
	}
	b.WriteString("\n所有破坏性动作必须由授权人员在备份/虚拟化/装机平台二次确认。\n")
	return b.String()
}

const windowsScript = `# Guardian Windows Recovery Script
# Generated: {{comment .Generated}}
# Incident: {{comment .IncidentLevel}} / Confidence: {{comment .Confidence}}
# Confirm destructive steps manually before running.
{{if .BaselinePath}}param([switch]$Verify)
{{end}}

$ErrorActionPreference = "Stop"
$WorkDir = {{psq .WorkDir}}
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
{{if .BaselinePath}}
if ($Verify) {
  & {{psq .GuardianPath}} -recover-baseline {{psq .BaselinePath}} | Out-File -Encoding utf8 (Join-Path $WorkDir "guardian-baseline-verify.json")
  exit $LASTEXITCODE
}
{{end}}

Write-Host "[0/6] Preserve evidence"
& {{psq .GuardianPath}} -evidence auto
& {{psq .GuardianPath}} -json | Out-File -Encoding utf8 (Join-Path $WorkDir "guardian-scan.json")

Write-Host "[1/6] Inventory backup/snapshots"
if (Get-Command vssadmin -ErrorAction SilentlyContinue) { vssadmin list shadows | Out-File (Join-Path $WorkDir "vss-shadows.txt") }
if (Get-Command wbadmin -ErrorAction SilentlyContinue) { wbadmin get versions | Out-File (Join-Path $WorkDir "wbadmin-versions.txt") }

Write-Host "[2/6] Containment candidates"
{{range .Actions}}{{if eq .Stage "contain"}}Write-Host {{psq (printf " - %s (%s): %s" .Name .Mode .Reason)}}
{{end}}{{end}}

Write-Host "[3/6] Restore guidance"
Write-Host {{psq (printf "Recommended mode: %s" .RestoreMode)}}
Write-Host {{psq (printf "Provider: %s" .Provider)}}
{{range .ProviderSteps}}Write-Host {{psq .}}
{{end}}
Write-Host "For wbadmin restore, choose a clean version from wbadmin-versions.txt, then run:"
Write-Host "  wbadmin start recovery -version:<VERSION> -itemType:File -items:<PATH> -recoveryTarget:<TARGET>"

Write-Host "[4/6] Rebuild guidance"
Write-Host "If ransomware/rootkit/system tamper is suspected, rebuild from trusted image/WDS/MDT, then restore business data only."

Write-Host "[5/6] Post-restore verification"
& {{psq .GuardianPath}} -json | Out-File -Encoding utf8 (Join-Path $WorkDir "guardian-post-restore.json")
Write-Host "Import guardian-ioc.txt to other hosts and verify no high-risk items remain."
{{if .BaselinePath}}Write-Host "After restore, run this script with -Verify and review guardian-baseline-verify.json."
{{end}}
`

const linuxScript = `#!/bin/sh
# Guardian Linux Recovery Script
# Generated: {{comment .Generated}}
# Incident: {{comment .IncidentLevel}} / Confidence: {{comment .Confidence}}
# Confirm destructive steps manually before running.
set -eu

WORKDIR={{quote .WorkDir}}
GUARDIAN={{quote .GuardianPath}}
mkdir -p -- "$WORKDIR"
chmod 700 -- "$WORKDIR"
{{if .BaselinePath}}
BASELINE={{quote .BaselinePath}}
if [ "${1:-}" = verify ]; then
  "$GUARDIAN" -recover-baseline "$BASELINE" > "$WORKDIR/guardian-baseline-verify.json"
  exit
fi
{{end}}

echo "[0/6] Preserve evidence"
"$GUARDIAN" -evidence auto || true
"$GUARDIAN" -json > "$WORKDIR/guardian-scan.json" || true
journalctl --no-pager > "$WORKDIR/journalctl.txt" 2>/dev/null || true

echo "[1/6] Inventory backup/snapshots"
command -v restic >/dev/null 2>&1 && restic snapshots > "$WORKDIR/restic-snapshots.txt" || true
command -v borg >/dev/null 2>&1 && borg list > "$WORKDIR/borg-list.txt" || true
command -v timeshift >/dev/null 2>&1 && timeshift --list > "$WORKDIR/timeshift-list.txt" || true
command -v snapper >/dev/null 2>&1 && snapper list > "$WORKDIR/snapper-list.txt" || true

echo "[2/6] Containment candidates"
{{range .Actions}}{{if eq .Stage "contain"}}printf '%s\n' {{quote (printf " - %s (%s): %s" .Name .Mode .Reason)}}
{{end}}{{end}}

echo "[3/6] Restore guidance"
printf '%s\n' {{quote (printf "Recommended mode: %s" .RestoreMode)}}
printf '%s\n' {{quote (printf "Provider: %s" .Provider)}}
{{range .ProviderSteps}}printf '%s\n' {{quote .}}
{{end}}
cat <<'EOF'
Restic example:
  export RESTIC_REPOSITORY=<repo>
  export RESTIC_PASSWORD=<password>
  restic restore <snapshot-id> --target /mnt/recovery

Borg example:
  export BORG_REPO=<repo>
  borg extract ::<archive>

Rsync example:
  rsync -aHAX --numeric-ids <backup>/ <target>/

Timeshift/Snapper rollback must be confirmed on console or recovery media.
EOF

echo "[4/6] Rebuild guidance"
echo "For ransomware/rootkit/system tamper: reinstall OS from trusted media/PXE, patch, rotate credentials, then restore business data."

echo "[5/6] Post-restore verification"
{{if .BaselinePath}}
echo 'After restoring and booting the target, rerun this script with the verify argument.'
echo 'See guardian-baseline-verify.json in the work directory for drift and remaining high-risk findings.'
{{else}}
"$GUARDIAN" -json > "$WORKDIR/guardian-post-restore.json" || true
{{end}}
echo "Import guardian-ioc.txt to other hosts and verify no high-risk items remain."
`
