// Package report 把一次扫描结果导出为可归档、可交接的取证证据：
// 完整 JSON 或自包含（无外链）的 HTML 报告。
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardian/model"
)

// JSON 返回缩进美化后的完整结果 JSON。
func JSON(res model.ScanResult) ([]byte, error) {
	return json.MarshalIndent(res, "", "  ")
}

type htmlData struct {
	Res           model.ScanResult
	Generated     string
	HighProcs     []model.ProcessInfo
	HighConns     []model.Connection
	HighPersis    []model.PersistenceItem
	HighAccount   []model.AccountItem
	HighEvents    []model.EventLogItem
	HighFiles     []model.FileTimelineItem
	HighWeb       []model.WebLogItem
	HighCmd       []model.CmdHistoryItem
	HighIntegrity []model.IntegrityItem
	HighRules     []model.RuleHitItem
	Narrative     string
	Advice        []string
}

func isRisk(l model.RiskLevel) bool {
	return l == model.RiskHigh || l == model.RiskMedium
}

// HTML 生成自包含的暗色 HTML 报告。
func HTML(res model.ScanResult) ([]byte, error) {
	d := htmlData{Res: res, Generated: time.Now().Format("2006-01-02 15:04:05")}
	for _, p := range res.Processes {
		if isRisk(p.RiskLevel) {
			d.HighProcs = append(d.HighProcs, p)
		}
	}
	for _, c := range res.Connections {
		if isRisk(c.RiskLevel) {
			d.HighConns = append(d.HighConns, c)
		}
	}
	for _, p := range res.Persistence {
		if isRisk(p.RiskLevel) {
			d.HighPersis = append(d.HighPersis, p)
		}
	}
	for _, a := range res.Accounts {
		if isRisk(a.RiskLevel) {
			d.HighAccount = append(d.HighAccount, a)
		}
	}
	for _, e := range res.EventLogs {
		if isRisk(e.RiskLevel) {
			d.HighEvents = append(d.HighEvents, e)
		}
	}
	for _, f := range res.FileTimeline {
		if isRisk(f.RiskLevel) {
			d.HighFiles = append(d.HighFiles, f)
		}
	}
	for _, w := range res.WebLogs {
		if isRisk(w.RiskLevel) {
			d.HighWeb = append(d.HighWeb, w)
		}
	}
	for _, c := range res.CmdHistory {
		if isRisk(c.RiskLevel) {
			d.HighCmd = append(d.HighCmd, c)
		}
	}
	for _, it := range res.Integrity {
		if isRisk(it.RiskLevel) {
			d.HighIntegrity = append(d.HighIntegrity, it)
		}
	}
	for _, rh := range res.RuleHits {
		if isRisk(rh.RiskLevel) {
			d.HighRules = append(d.HighRules, rh)
		}
	}
	d.Narrative = buildNarrative(res)
	d.Advice = buildAdvice(res)

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, d); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

var tmpl = template.Must(AddIntrusionPathTemplate(template.Must(template.New("report").Funcs(template.FuncMap{
	"join":  func(s []string) string { return strings.Join(s, "；") },
	"label": riskLabel,
	"hsize": humanSize,
}).Parse(reportHTML))))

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

// buildNarrative 基于统计与时间线，生成一段攻击链研判叙事。
func buildNarrative(res model.ScanResult) string {
	h, m := res.Summary.HighCount, res.Summary.MediumCount
	if h == 0 && m == 0 {
		return ""
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "本次在主机 %s（%s）上共发现高危 %d 项、可疑 %d 项。", res.Host.Hostname, res.Host.Platform, h, m)
	if n := len(res.Timeline); n > 0 {
		fmt.Fprintf(&sb, "可疑活动时间线覆盖 %s 至 %s（%d 个事件），可据此还原攻击链。", res.Timeline[0].Time, res.Timeline[n-1].Time, n)
	}
	if res.Summary.SilverFoxCount > 0 {
		fmt.Fprintf(&sb, "⚠ 其中检测到疑似银狐木马(ValleyRAT/Winos) %d 处，需优先处置。", res.Summary.SilverFoxCount)
	}
	return sb.String()
}

// buildAdvice 基于命中的问题类型，给出针对性的处置建议清单。
func buildAdvice(res model.ScanResult) []string {
	if res.Industrial != nil && res.Industrial.Detected {
		return []string{"通知 OT 运维并保全日志、项目哈希及网络现场。请由现场人员核查 PLC 实体钥匙开关位置；禁止通过 Guardian 隔离网络或结束进程。"}
	}
	risk := func(l model.RiskLevel) bool { return l == model.RiskHigh || l == model.RiskMedium }
	flag := map[string]bool{}
	for _, p := range res.Processes {
		if risk(p.RiskLevel) {
			flag["proc"] = true
		}
	}
	for _, c := range res.Connections {
		if risk(c.RiskLevel) {
			flag["conn"] = true
		}
	}
	for _, p := range res.Persistence {
		if !risk(p.RiskLevel) {
			continue
		}
		switch p.Category {
		case "Webshell":
			flag["web"] = true
		case "内核模块", "隐藏端口", "LD_PRELOAD", "隐藏进程":
			flag["rootkit"] = true
		default:
			flag["persist"] = true
		}
	}
	for _, x := range res.Accounts {
		if risk(x.RiskLevel) {
			flag["acct"] = true
		}
	}
	for _, x := range res.FileTimeline {
		if risk(x.RiskLevel) {
			flag["file"] = true
		}
	}
	for _, x := range res.WebLogs {
		if risk(x.RiskLevel) {
			flag["weblog"] = true
		}
	}
	for _, x := range res.CmdHistory {
		if risk(x.RiskLevel) {
			flag["cmd"] = true
		}
	}
	for _, x := range res.Integrity {
		if risk(x.RiskLevel) {
			flag["integ"] = true
		}
	}

	var a []string
	if flag["proc"] {
		a = append(a, "结束并隔离高危进程，保全样本（SHA256 已提取至 IOC 清单）以便溯源。")
	}
	if flag["conn"] || flag["weblog"] {
		a = append(a, "用防火墙封禁高危外联 / 攻击来源 IP，排查 C2 通信与 Web 入口漏洞。")
	}
	if flag["web"] || flag["file"] {
		a = append(a, "隔离 Webshell 与可疑落地文件，审计 Web 应用上传点 / 反序列化 / 命令执行漏洞。")
	}
	if flag["acct"] {
		a = append(a, "禁用或删除影子 / 克隆账号，重置相关口令，清理 authorized_keys 中的陌生公钥。")
	}
	if flag["persist"] {
		a = append(a, "清除可疑自启 / 计划任务 / 服务等持久化项，确认无残留触发点。")
	}
	if flag["cmd"] {
		a = append(a, "审计可疑命令历史，确认攻击者操作范围与横向移动路径。")
	}
	if flag["integ"] {
		a = append(a, "系统命令疑似被替换，建议从可信源重装对应软件包并核对哈希。")
	}
	if flag["rootkit"] {
		a = append(a, "发现 Rootkit / 内核级后门迹象，强烈建议离线取证后重装系统。")
	}
	if len(a) > 0 {
		a = append(a, "通用：先保全日志与内存证据再清理；修改全部相关口令；修复入口漏洞后再恢复上线。")
	}
	return a
}

// IOCText 从扫描结果中自动提取高危/可疑的哈希、IP、路径，生成可供 -ioc 复用的 IOC 清单。
func IOCText(res model.ScanResult) []byte {
	risk := func(l model.RiskLevel) bool { return l == model.RiskHigh || l == model.RiskMedium }
	hashes, ips, paths := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, p := range res.Processes {
		if risk(p.RiskLevel) && p.SHA256 != "" {
			hashes[p.SHA256] = true
		}
	}
	for _, f := range res.FileTimeline {
		if risk(f.RiskLevel) {
			if f.SHA256 != "" {
				hashes[f.SHA256] = true
			}
			if f.Path != "" {
				paths[f.Path] = true
			}
		}
	}
	for _, c := range res.Connections {
		if risk(c.RiskLevel) && c.RemoteAddr != "" {
			ips[c.RemoteAddr] = true
		}
	}
	for _, w := range res.WebLogs {
		if risk(w.RiskLevel) && w.ClientIP != "" {
			ips[w.ClientIP] = true
		}
	}
	for _, p := range res.Persistence {
		if risk(p.RiskLevel) && p.Command != "" {
			switch p.Category {
			case "Webshell", "SUID/SGID", "LD_PRELOAD":
				paths[p.Command] = true
			}
		}
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "# Guardian 自动提取 IOC · 主机 %s · %s\n", res.Host.Hostname, time.Now().Format("2006-01-02 15:04:05"))
	sb.WriteString("# 用法：在其它主机执行  guardian -ioc <本文件>  即可批量比对命中\n")
	writeSet := func(title string, set map[string]bool) {
		if len(set) == 0 {
			return
		}
		keys := make([]string, 0, len(set))
		for k := range set {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		sb.WriteString("\n# === " + title + " ===\n")
		for _, k := range keys {
			sb.WriteString(k + "\n")
		}
	}
	writeSet("文件哈希 (SHA256)", hashes)
	writeSet("IP 地址", ips)
	writeSet("文件路径 / 关键词", paths)
	if len(hashes)+len(ips)+len(paths) == 0 {
		sb.WriteString("\n# （本次未发现高危/可疑 IOC）\n")
	}
	return []byte(sb.String())
}

const reportHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<title>Guardian 应急响应报告 · {{.Res.Host.Hostname}}</title>
<style>
  :root{--bg:#0f121c;--elev:#161b29;--elev2:#1d2435;--border:#2a3147;--text:#e6e9f0;--dim:#94a3b8;
    --high:#f87171;--medium:#fbbf24;--low:#60a5fa;--ok:#34d399;--accent:#38bdf8;}
  *{box-sizing:border-box;}
  body{margin:0;background:var(--bg);color:var(--text);font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;font-size:13px;padding:28px;}
  h1{font-size:22px;margin:0 0 4px;}
  h2{font-size:16px;margin:26px 0 10px;border-left:3px solid var(--accent);padding-left:9px;}
  .sub{color:var(--dim);margin-bottom:18px;}
  .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:12px;margin:14px 0 6px;}
  .card{background:var(--elev);border:1px solid var(--border);border-radius:10px;padding:14px;}
  .num{font-size:26px;font-weight:700;}
  .lbl{color:var(--dim);font-size:12px;margin-top:2px;}
  .c-high .num{color:var(--high);}.c-medium .num{color:var(--medium);}.c-low .num{color:var(--low);}
  table{width:100%;border-collapse:collapse;margin-top:6px;background:var(--elev);border:1px solid var(--border);border-radius:8px;overflow:hidden;}
  th,td{padding:7px 10px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top;word-break:break-all;}
  th{background:var(--elev2);color:var(--dim);font-weight:600;white-space:nowrap;}
  tr:hover td{background:rgba(56,189,248,.05);}
  .mono{font-family:"Cascadia Code","Consolas",monospace;font-size:12px;}
  .badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;font-weight:600;white-space:nowrap;}
  .b-high{background:rgba(239,68,68,.18);color:var(--high);border:1px solid rgba(239,68,68,.45);}
  .b-medium{background:rgba(245,158,11,.16);color:var(--medium);border:1px solid rgba(245,158,11,.45);}
  .b-low{background:rgba(59,130,246,.16);color:var(--low);border:1px solid rgba(59,130,246,.4);}
  .b-info{background:rgba(148,163,184,.12);color:var(--dim);border:1px solid rgba(148,163,184,.3);}
  .reasons{color:var(--medium);font-size:12px;}
  .empty{color:var(--ok);padding:10px 0;}
  footer{margin-top:30px;color:var(--dim);font-size:11px;border-top:1px solid var(--border);padding-top:12px;}
</style>
</head>
<body>
  <h1>🛡 Guardian 应急响应报告</h1>
  <div class="sub">
    主机 <b>{{.Res.Host.Hostname}}</b> · {{.Res.Host.Platform}} {{.Res.Host.PlatformVer}}（{{.Res.Host.KernelArch}}）<br>
    扫描时间 {{.Res.ScanTime}} · 耗时 {{.Res.DurationMs}}ms · 报告生成 {{.Generated}}{{if .Res.ToolVersion}}<br>
    采集工具 Guardian {{.Res.ToolVersion}}{{end}}
  </div>

  {{/* 运行环境声明必须排在统计卡片之前。视野受限时，下面每一个数字都只描述那个
       受限视野里的情况——「进程 47」在容器里是真话，读的人却会把它当成宿主机的
       进程总数。声明放到数字后面就晚了。 */}}
  {{if .Res.Runtime.Kind}}{{with .Res.Runtime}}
  {{if .Isolated}}
  <div style="background:rgba(245,158,11,.15);border:1px solid rgba(245,158,11,.6);color:#fbbf24;padding:12px 16px;border-radius:8px;margin:10px 0 4px;line-height:1.75">
    <b>⚠ 本次扫描运行在{{.Headline}}——下面所有结论的适用范围受此限制</b>
    <ul style="margin:8px 0 0;padding-left:20px">{{range .Scope}}<li>{{.}}</li>{{end}}</ul>
    {{if .Evidence}}<div style="margin-top:8px;opacity:.85;font-size:12px">判定依据：{{range .Evidence}}{{.}}；{{end}}</div>{{end}}
  </div>
  {{else}}
  <div class="sub" style="margin-top:-6px">运行环境 <b>{{.Headline}}</b>{{range .Scope}}<br>{{.}}{{end}}</div>
  {{end}}
  {{if .Blindspots}}
  <div style="background:rgba(59,130,246,.12);border:1px solid rgba(59,130,246,.45);color:#93c5fd;padding:12px 16px;border-radius:8px;margin:8px 0 4px;line-height:1.75">
    <b>本机存在本次采集进不去的环境</b>
    <ul style="margin:8px 0 0;padding-left:20px">{{range .Blindspots}}<li>{{.}}</li>{{end}}</ul>
  </div>
  {{end}}
  {{end}}{{else}}
  <div class="sub" style="margin-top:-6px">本次结果未附运行环境声明（可能来自旧版本导入）——无法确认采集是否受容器或 WSL 等隔离环境遮挡</div>
  {{end}}

  {{/* 超时声明同样排在统计卡片之前，理由和运行环境那条一样：卡住的采集会让下面的
       数字变小甚至归零，而小和零看上去就是「干净」。放到数字后面，读的人已经先
       松了一口气了。 */}}
  {{if .Res.TimeoutHeadline}}
  <div style="background:rgba(239,68,68,.14);border:1px solid rgba(239,68,68,.55);color:#fca5a5;padding:12px 16px;border-radius:8px;margin:10px 0 4px;line-height:1.75">
    <b>⚠ {{.Res.TimeoutHeadline}}——下面的数字是不完整的</b>
    <ul style="margin:8px 0 0;padding-left:20px">{{range .Res.TimeoutScope}}<li>{{.}}</li>{{end}}</ul>
  </div>
  {{end}}

  <div class="cards">
    <div class="card c-high"><div class="num">{{.Res.Summary.HighCount}}</div><div class="lbl">高危项</div></div>
    <div class="card c-medium"><div class="num">{{.Res.Summary.MediumCount}}</div><div class="lbl">可疑项</div></div>
    <div class="card c-low"><div class="num">{{.Res.Summary.LowCount}}</div><div class="lbl">关注项</div></div>
    <div class="card"><div class="num">{{.Res.Summary.ProcessCount}}</div><div class="lbl">进程</div></div>
    <div class="card"><div class="num">{{.Res.Summary.ConnectionCount}}</div><div class="lbl">连接</div></div>
    <div class="card"><div class="num">{{.Res.Summary.PersistenceCount}}</div><div class="lbl">自启项</div></div>
    <div class="card"><div class="num">{{.Res.Summary.AccountCount}}</div><div class="lbl">账号</div></div>
    <div class="card"><div class="num">{{.Res.Summary.EventLogCount}}</div><div class="lbl">日志事件</div></div>
    <div class="card"><div class="num">{{.Res.Summary.FileTimelineCount}}</div><div class="lbl">文件时间线</div></div>
    <div class="card"><div class="num">{{.Res.Summary.WebLogCount}}</div><div class="lbl">Web 日志</div></div>
    <div class="card"><div class="num">{{.Res.Summary.CmdHistoryCount}}</div><div class="lbl">命令历史</div></div>
    <div class="card"><div class="num">{{.Res.Summary.IntegrityCount}}</div><div class="lbl">命令完整性</div></div>
    <div class="card"><div class="num">{{.Res.Summary.RuleHitCount}}</div><div class="lbl">规则命中</div></div>
  </div>

  {{if .Res.Summary.SilverFoxCount}}<div style="background:rgba(239,68,68,.15);border:1px solid rgba(239,68,68,.5);color:#f87171;padding:10px 14px;border-radius:8px;margin:8px 0 2px;font-weight:600;">🦊 检测到疑似银狐木马(ValleyRAT/Winos) {{.Res.Summary.SilverFoxCount}} 处，请重点排查并处置下列高危项。</div>{{end}}
  {{if .Res.Summary.FamilyCount}}<div style="background:rgba(239,68,68,.15);border:1px solid rgba(239,68,68,.5);color:#f87171;padding:10px 14px;border-radius:8px;margin:8px 0 2px;font-weight:600;">🧬 检测到已知恶意家族特征 {{.Res.Summary.FamilyCount}} 处（CobaltStrike / Mimikatz / PlugX / 远控 / 挖矿 / 勒索等），请重点排查下列高危项。</div>{{end}}

  {{if .Narrative}}<h2>攻击链研判</h2><p style="line-height:1.7">{{.Narrative}}</p>{{end}}
  {{if .Advice}}<h2>处置建议</h2><ul style="line-height:1.85">{{range .Advice}}<li>{{.}}</li>{{end}}</ul>{{end}}

  {{with .Res.Industrial}}{{if .Detected}}
  <h2>OT/ICS 只读检查</h2>
  <p>{{.HostRole}}{{if .Forced}}（强制保护）{{end}}{{if .Products}} · 产品：{{range .Products}}<span class="pill">{{.}}</span> {{end}}{{end}} · 禁止网络隔离和结束进程</p>
  <p>协议会话 {{len .ProtocolSessions}} · 项目文件 {{len .ProjectFiles}} · 日志告警 {{len .LogAlerts}} · 风险发现 {{len .Findings}}</p>
  {{if .Findings}}<table><thead><tr><th>等级</th><th>类别</th><th>目标</th><th>详情</th></tr></thead><tbody>
    {{range .Findings}}<tr><td>{{.RiskLevel}}</td><td>{{.Category}}</td><td>{{.Target}}</td><td>{{.Detail}}</td></tr>{{end}}
  </tbody></table>{{else}}<p>已读取的来源中未发现 OT/ICS 风险；请核对采集范围和读取缺口。</p>{{end}}
  {{if .ProtocolSessions}}<table><thead><tr><th>协议</th><th>本地地址 / 端口</th><th>远端地址 / 端口</th><th>状态</th><th>进程</th></tr></thead><tbody>
    {{range .ProtocolSessions}}<tr><td>{{.Protocol}}</td><td>{{.LocalAddr}} / {{.LocalPort}}</td><td>{{.RemoteAddr}} / {{.RemotePort}}</td><td>{{.Status}}</td><td>{{.ProcessName}} ({{.PID}})</td></tr>{{end}}
  </tbody></table>{{end}}
  {{if .ProjectFiles}}<table><thead><tr><th>项目文件</th><th>产品</th><th>SHA-256</th><th>基线状态</th></tr></thead><tbody>
    {{range .ProjectFiles}}<tr><td>{{.Path}}</td><td>{{.Product}}</td><td>{{.SHA256}}</td><td>{{.BaselineStatus}}</td></tr>{{end}}
  </tbody></table>{{end}}
  {{if .LogAlerts}}<table><thead><tr><th>日志文件</th><th>行号</th><th>告警</th></tr></thead><tbody>
    {{range .LogAlerts}}<tr><td>{{.Path}}</td><td>{{.Line}}</td><td>{{.Detail}}</td></tr>{{end}}
  </tbody></table>{{end}}
  {{end}}{{end}}

  <h2>重点风险 · 进程（{{len .HighProcs}}）</h2>
  {{if .HighProcs}}
  <table><thead><tr><th>风险</th><th>PID</th><th>进程</th><th>路径 / 命令行</th><th>SHA256</th></tr></thead><tbody>
  {{range .HighProcs}}<tr>
    <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
    <td>{{.PID}}</td>
    <td>{{.Name}}<br><span class="reasons">{{join .RiskReasons}}</span></td>
    <td class="mono">{{.Exe}}<br>{{.Cmdline}}</td>
    <td class="mono">{{.SHA256}}</td>
  </tr>{{end}}
  </tbody></table>
  {{else}}<div class="empty">✓ 无高危/可疑进程</div>{{end}}

  <h2>重点风险 · 网络（{{len .HighConns}}）</h2>
  {{if .HighConns}}
  <table><thead><tr><th>风险</th><th>协议</th><th>本地</th><th>远端</th><th>状态</th><th>PID</th><th>进程</th></tr></thead><tbody>
  {{range .HighConns}}<tr>
    <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
    <td>{{.Proto}}</td>
    <td class="mono">{{.LocalAddr}}:{{.LocalPort}}</td>
    <td class="mono">{{.RemoteAddr}}:{{.RemotePort}}</td>
    <td>{{.Status}}</td>
    <td>{{.PID}}</td>
    <td>{{.ProcessName}}<br><span class="reasons">{{join .RiskReasons}}</span></td>
  </tr>{{end}}
  </tbody></table>
  {{else}}<div class="empty">✓ 无高危/可疑连接</div>{{end}}

  <h2>重点风险 · 自启 / 持久化（{{len .HighPersis}}）</h2>
  {{if .HighPersis}}
  <table><thead><tr><th>风险</th><th>类型</th><th>名称</th><th>命令 / 路径</th></tr></thead><tbody>
  {{range .HighPersis}}<tr>
    <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
    <td>{{.Category}}</td>
    <td>{{.Name}}<br><span class="reasons">{{join .RiskReasons}}</span></td>
    <td class="mono">{{.Command}}<br>{{.Location}}</td>
  </tr>{{end}}
  </tbody></table>
  {{else}}<div class="empty">✓ 无高危/可疑自启项</div>{{end}}

  <h2>重点风险 · 账号（{{len .HighAccount}}）</h2>
  {{if .HighAccount}}
  <table><thead><tr><th>风险</th><th>账号</th><th>UID</th><th>口令</th><th>sudo 提权</th><th>SSH 公钥</th><th>Shell / Home</th></tr></thead><tbody>
  {{range .HighAccount}}<tr>
    <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
    <td>{{.Username}}<br><span class="reasons">{{join .RiskReasons}}</span></td>
    <td>{{.UID}}</td>
    <td>{{.PasswdStatus}}</td>
    <td class="mono">{{.Sudo}}</td>
    <td class="mono">{{if .SSHKeys}}{{.SSHKeys}} 条 {{.SSHKeyInfo}}{{end}}</td>
    <td class="mono">{{.Shell}}<br>{{.HomeDir}}</td>
  </tr>{{end}}
  </tbody></table>
  {{else}}<div class="empty">✓ 无高危/可疑账号</div>{{end}}

  <h2>重点风险 · 日志审计（{{len .HighEvents}}）</h2>
  {{if .HighEvents}}
  <table><thead><tr><th>风险</th><th>时间</th><th>日志</th><th>事件ID</th><th>含义</th><th>详情</th></tr></thead><tbody>
  {{range .HighEvents}}<tr>
    <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
    <td class="mono">{{.Time}}</td>
    <td>{{.Channel}}</td>
    <td>{{if .EventID}}{{.EventID}}{{else}}-{{end}}</td>
    <td>{{.Category}}<br><span class="reasons">{{join .RiskReasons}}</span></td>
    <td class="mono">{{.Detail}}</td>
  </tr>{{end}}
  </tbody></table>
  {{else}}<div class="empty">✓ 无高危/可疑日志事件（或无权限读取安全日志，建议以管理员运行）</div>{{end}}

  <h2>重点风险 · 文件时间线（{{len .HighFiles}}）</h2>
  {{if .HighFiles}}
  <table><thead><tr><th>风险</th><th>修改时间</th><th>文件</th><th>大小</th><th>属主</th><th>路径</th><th>SHA256</th></tr></thead><tbody>
  {{range .HighFiles}}<tr>
    <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
    <td class="mono">{{.ModTime}}{{if .Timestomp}}<br><span class="reasons">⚠ mtime 不可信<br>{{.TrustSource}} {{.TrustTime}}</span>{{end}}</td>
    <td>{{.Name}}<br><span class="reasons">{{join .RiskReasons}}</span></td>
    <td class="mono">{{hsize .Size}}</td>
    <td class="mono">{{.Owner}}</td>
    <td class="mono">{{.Dir}}</td>
    <td class="mono">{{.SHA256}}</td>
  </tr>{{end}}
  </tbody></table>
  {{else}}<div class="empty">✓ 近 7 天内无高危/可疑落地文件</div>{{end}}

  <h2>重点风险 · Web 访问日志（{{len .HighWeb}}）</h2>
  {{if .HighWeb}}
  <table><thead><tr><th>风险</th><th>来源 IP</th><th>请求数</th><th>4xx</th><th>路径数</th><th>User-Agent</th><th>代表请求</th></tr></thead><tbody>
  {{range .HighWeb}}<tr>
    <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
    <td class="mono">{{.ClientIP}}<br><span class="reasons">{{join .RiskReasons}}</span></td>
    <td>{{.Hits}}</td><td>{{.Bad4xx}}</td><td>{{.Paths}}</td>
    <td class="mono">{{.UserAgent}}</td>
    <td class="mono">{{.SamplePath}}</td>
  </tr>{{end}}
  </tbody></table>
  {{else}}<div class="empty">✓ 无高危/可疑 Web 访问来源</div>{{end}}

  {{template "intrusionPath" .Res.IntrusionPath}}
  <h2>攻击时间线 · 事件复原（{{len .Res.Timeline}}）</h2>
  {{if .Res.Timeline}}
  <table><thead><tr><th>时间</th><th>类别</th><th>风险</th><th>对象</th><th>详情</th></tr></thead><tbody>
  {{range .Res.Timeline}}<tr>
    <td class="mono">{{.Time}}</td>
    <td>{{.Kind}}</td>
    <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
    <td>{{.Summary}}</td>
    <td class="mono">{{.Detail}}</td>
  </tr>{{end}}
  </tbody></table>
  {{else}}<div class="empty">✓ 无时间线事件</div>{{end}}

  <h2>重点风险 · 命令历史（{{len .HighCmd}}）</h2>
  {{if .HighCmd}}
  <table><thead><tr><th>风险</th><th>用户</th><th>Shell</th><th>命令</th></tr></thead><tbody>
  {{range .HighCmd}}<tr>
    <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
    <td>{{.User}}</td>
    <td>{{.Shell}}</td>
    <td class="mono">{{.Command}}<br><span class="reasons">{{join .RiskReasons}}</span></td>
  </tr>{{end}}
  </tbody></table>
  {{else}}<div class="empty">✓ 无高危/可疑命令历史</div>{{end}}

  <h2>重点风险 · 命令完整性（{{len .HighIntegrity}}）</h2>
  {{if .HighIntegrity}}
  <table><thead><tr><th>风险</th><th>命令路径</th><th>校验工具</th><th>标志位</th></tr></thead><tbody>
  {{range .HighIntegrity}}<tr>
    <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
    <td class="mono">{{.Path}}<br><span class="reasons">{{join .RiskReasons}}</span></td>
    <td>{{.Tool}}</td>
    <td class="mono">{{.Issue}}</td>
  </tr>{{end}}
  </tbody></table>
  {{else if ne .Res.Runtime.Kind "离线证据"}}<div class="empty">✓ 关键系统命令完整性正常</div>{{end}}

  <h2>重点风险 · 规则命中（{{len .HighRules}}）</h2>
  {{if .HighRules}}
  <table><thead><tr><th>风险</th><th>规则</th><th>家族</th><th>命中模式</th><th>文件</th></tr></thead><tbody>
  {{range .HighRules}}<tr>
    <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
    <td>{{.Rule}}</td><td>{{.Family}}</td>
    <td class="mono">{{.Matched}}</td>
    <td class="mono">{{.Path}}</td>
  </tr>{{end}}
  </tbody></table>
  {{else}}<div class="empty">✓ 规则引擎未命中</div>{{end}}

  {{with .Res.MemoryAnomalies}}
  <h2>离线内存异常（{{len .}}）</h2>
  <table><thead><tr><th>风险</th><th>类型</th><th>路径</th><th>地址</th><th>原因</th></tr></thead><tbody>
  {{range .}}<tr>
    <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
    <td>{{.Kind}}</td><td>{{.Path}}</td><td>{{printf "0x%x" .Address}}</td><td>{{join .RiskReasons}}</td>
  </tr>{{end}}
  </tbody></table>
  {{end}}

  {{with .Res.Findings}}
  <h2>离线发现（{{len .}}）</h2>
  <table><thead><tr><th>风险</th><th>维度</th><th>发现</th><th>来源</th><th>原因</th></tr></thead><tbody>
  {{range .}}<tr>
    <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
    <td>{{.Category}}</td><td>{{.Title}}</td><td>{{.Source}}</td><td>{{join .RiskReasons}}</td>
  </tr>{{end}}
  </tbody></table>
  {{end}}

  {{if .Res.Coverage}}
  <h2>本次采集范围（{{len .Res.Coverage}} 个维度）</h2>
  <p style="color:var(--dim);line-height:1.7;margin:0 0 8px">
    报告里某个维度为空，可能是这台机器确实干净，也可能是该维度<b>未被执行</b>。两者结论相反，因此逐项列出。
    读结论前请先确认关注的维度状态为「已执行」——标为「本平台不支持」或「已跳过」的维度不构成任何阴性结论。<br>
    这份清单只回答「查了哪些维度」，不回答「查的是哪台机器」——后者见报告开头的运行环境声明。
    若本工具跑在容器或 WSL 里，下表每一项都会显示「已执行」，而它们描述的全是那个隔离环境内部的情况。
  </p>
  <table><thead><tr><th>维度</th><th>状态</th><th>条目数</th><th>说明</th></tr></thead><tbody>
  {{range .Res.Coverage}}<tr>
    <td>{{.Dimension}}</td>
    <td><span class="badge {{if .Ran}}b-low{{else if eq .Status "已跳过"}}b-medium{{else}}b-info{{end}}">{{.Status}}</span></td>
    <td class="mono">{{if or .Ran (eq .Status "未完整采集")}}{{.Count}}{{else}}—{{end}}</td>
    <td style="color:var(--dim)">{{.Note}}</td>
  </tr>{{end}}
  </tbody></table>
  {{end}}

  {{if .Res.Sources}}
  <h2>采集源读取明细（{{len .Res.Sources}} 个来源）</h2>
  {{if .Res.SourceHeadline}}<p style="color:#f59e0b;line-height:1.7;margin:0 0 8px">{{.Res.SourceHeadline}}。未完整读取的来源对应的空白或低计数不代表无异常。</p>{{end}}
  <table><thead><tr><th>维度</th><th>片段</th><th>采集源</th><th>状态</th><th>计数</th><th>说明</th></tr></thead><tbody>
  {{range .Res.Sources}}<tr>
    <td>{{.Dimension}}</td>
    <td style="color:var(--dim)">{{.Part}}</td>
    <td class="mono">{{.Source}}</td>
    <td style="white-space:nowrap"><span class="badge {{if eq .Status "已读"}}b-low{{else if eq .Status "未发现"}}b-info{{else if eq .Status "触发上限"}}b-medium{{else}}b-high{{end}}">{{.Status}}</span></td>
    <td class="mono" style="white-space:nowrap">{{if .Count}}{{.Count}}{{else}}—{{end}}</td>
    <td style="color:var(--dim)">{{.Detail}}</td>
  </tr>{{end}}
  </tbody></table>
  {{end}}

  <footer>本报告由 Guardian 应急响应工具自动生成，仅供授权的安全排查与取证留存使用。</footer>
</body>
</html>`
