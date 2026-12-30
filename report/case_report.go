package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"sort"
	"strconv"
	"strings"

	"guardian/model"
)

// CaseJSON 返回缩进美化后的多主机关联结果 JSON。
func CaseJSON(c model.CaseCorrelation) ([]byte, error) {
	return json.MarshalIndent(c, "", "  ")
}

// SanitizeCSVCell 防止电子表格软件（如 Excel）把攻击者可控证据字段当作公式执行。
// 当字段以 \t/\r 开头或去除前导空白后以 =/+/-/@ 开头时，前置单引号中和公式语义。
func SanitizeCSVCell(s string) string {
	if s == "" {
		return s
	}
	if s[0] == '\t' || s[0] == '\r' {
		return "'" + s
	}
	trimmed := strings.TrimLeft(s, " \t\r\n")
	if trimmed != "" {
		switch trimmed[0] {
		case '=', '+', '-', '@':
			return "'" + s
		}
	}
	return s
}

// CaseCSV 将案件级统一时间线导出为 CSV（UTF-8，可导入 Timesketch / Excel）。
func CaseCSV(c model.CaseCorrelation) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{"host_id", "hostname", "time", "unix", "kind", "risk", "summary", "detail", "correlation_tags"}); err != nil {
		return nil, err
	}
	writeRow := func(ev model.CaseTimelineEvent) error {
		return w.Write([]string{
			SanitizeCSVCell(ev.HostID),
			SanitizeCSVCell(ev.Hostname),
			SanitizeCSVCell(ev.Time),
			strconv.FormatInt(ev.Unix, 10),
			SanitizeCSVCell(ev.Kind),
			SanitizeCSVCell(string(ev.RiskLevel)),
			SanitizeCSVCell(ev.Summary),
			SanitizeCSVCell(ev.Detail),
			SanitizeCSVCell(strings.Join(ev.CorrelationTags, "; ")),
		})
	}
	for _, ev := range c.Timeline {
		if err := writeRow(ev); err != nil {
			return nil, err
		}
	}
	for _, ev := range c.UntimedTimeline {
		if err := writeRow(ev); err != nil {
			return nil, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type caseDiagramNode struct {
	ID       string
	Label    string
	SubLabel string
	X, Y     int
	Fill     string
	Stroke   string
	External bool
}

type caseDiagramEdge struct {
	ID         string
	FromLabel  string
	ToLabel    string
	Technique  string
	Confidence string
	Reason     string
	D          string
	Stroke     string
	LabelX     int
	LabelY     int
	ShortTech  string
}

type caseDiagram struct {
	Nodes  []caseDiagramNode
	Edges  []caseDiagramEdge
	Width  int
	Height int
}

func layoutCaseDiagram(c model.CaseCorrelation) caseDiagram {
	d := caseDiagram{Width: 960, Height: 120}
	if len(c.LateralEdges) == 0 {
		return d
	}

	hostByID := make(map[string]model.CaseHost, len(c.Hosts))
	for _, h := range c.Hosts {
		hostByID[h.ID] = h
	}

	// 收集参与横向边的节点并按列分层：0=外部源, 1=入口, 2=跳板, 3=目标。
	colNodes := make([][]string, 4)
	seen := make(map[string]bool)
	addNode := func(id string, col int) {
		if seen[id] {
			return
		}
		seen[id] = true
		colNodes[col] = append(colNodes[col], id)
	}

	for _, e := range c.LateralEdges {
		if e.FromExternal {
			addNode(e.FromID, 0)
		} else {
			addNode(e.FromID, hostDiagramCol(hostByID[e.FromID].Role))
		}
		addNode(e.ToID, hostDiagramCol(hostByID[e.ToID].Role))
	}

	// 压缩空列，使图形紧凑。
	var activeCols [][]string
	for _, col := range colNodes {
		if len(col) == 0 {
			continue
		}
		sort.Strings(col)
		activeCols = append(activeCols, col)
	}
	if len(activeCols) == 0 {
		return d
	}

	const (
		boxW    = 180
		boxH    = 58
		colGap  = 240
		rowGap  = 86
		marginX = 20
		marginY = 24
	)
	d.Width = max(720, marginX*2+(len(activeCols)-1)*colGap+boxW)

	nodeMap := make(map[string]caseDiagramNode)
	for ci, col := range activeCols {
		for ri, id := range col {
			x := marginX + ci*colGap
			y := marginY + ri*rowGap
			var node caseDiagramNode
			if strings.HasPrefix(id, "EXT:") {
				ip := strings.TrimPrefix(id, "EXT:")
				node = caseDiagramNode{
					ID:       id,
					Label:    truncateDiagramText(ip, 20),
					SubLabel: "外部来源",
					X:        x,
					Y:        y,
					Fill:     "#3b1d2a",
					Stroke:   "#e05a56",
					External: true,
				}
			} else {
				h := hostByID[id]
				fill, stroke := "#172b46", "#64748b"
				if h.HighCount > 0 {
					fill, stroke = "#2e1b24", "#e05a56"
				} else if h.MediumCount > 0 {
					fill, stroke = "#2d2518", "#d29228"
				}
				sub := fmt.Sprintf("%s · %s", h.ID, h.RoleLabel)
				if len(h.LocalIPs) > 0 {
					sub = fmt.Sprintf("%s · %s", h.ID, h.LocalIPs[0])
				}
				node = caseDiagramNode{
					ID:       id,
					Label:    truncateDiagramText(h.Hostname, 20),
					SubLabel: truncateDiagramText(sub, 24),
					X:        x,
					Y:        y,
					Fill:     fill,
					Stroke:   stroke,
				}
			}
			d.Height = max(d.Height, y+boxH+32)
			nodeMap[id] = node
			d.Nodes = append(d.Nodes, node)
		}
	}

	for _, e := range c.LateralEdges {
		a, okA := nodeMap[e.FromID]
		b, okB := nodeMap[e.ToID]
		if !okA || !okB {
			continue
		}
		stroke := "#60a5fa"
		if e.RiskLevel == model.RiskHigh {
			stroke = "#f87171"
		} else if e.RiskLevel == model.RiskMedium {
			stroke = "#fbbf24"
		}

		var pathD string
		var lx, ly int
		if a.X < b.X {
			x1, y1 := a.X+boxW, a.Y+boxH/2
			x2, y2 := b.X-6, b.Y+boxH/2
			mid := (x1 + x2) / 2
			pathD = fmt.Sprintf("M%d,%d C%d,%d %d,%d %d,%d", x1, y1, mid, y1, mid, y2, x2, y2)
			lx, ly = mid, (y1+y2)/2-6
		} else if a.X == b.X {
			x1, y1 := a.X+boxW, a.Y+boxH/2
			x2, y2 := b.X+boxW+4, b.Y+boxH/2
			pathD = fmt.Sprintf("M%d,%d C%d,%d %d,%d %d,%d", x1, y1, x1+42, y1, x1+42, y2, x2, y2)
			lx, ly = x1+46, (y1+y2)/2
		} else {
			// 回指边：从底部绕回，避免遮挡主路径。
			x1, y1 := a.X+boxW/2, a.Y+boxH
			x2, y2 := b.X+boxW/2, b.Y+boxH+4
			laneY := max(a.Y, b.Y) + boxH + 22
			d.Height = max(d.Height, laneY+20)
			pathD = fmt.Sprintf("M%d,%d V%d H%d V%d", x1, y1, laneY, x2, y2)
			lx, ly = (x1+x2)/2, laneY-5
		}

		d.Edges = append(d.Edges, caseDiagramEdge{
			ID:         e.ID,
			FromLabel:  e.FromLabel,
			ToLabel:    e.ToLabel,
			Technique:  e.Technique,
			Confidence: e.Confidence,
			Reason:     e.Reason,
			D:          pathD,
			Stroke:     stroke,
			LabelX:     lx,
			LabelY:     ly,
			ShortTech:  truncateDiagramText(e.ID+" "+e.Technique, 18),
		})
	}
	return d
}

func hostDiagramCol(role string) int {
	switch role {
	case model.CaseRoleEntry:
		return 1
	case model.CaseRolePivot:
		return 2
	case model.CaseRoleTarget:
		return 3
	default:
		return 2
	}
}

func truncateDiagramText(s string, limit int) string {
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit-1]) + "…"
}

// CaseHTML 生成自包含（无外链）的多主机案件关联 HTML 报告，内含跨主机横向移动 SVG 图谱与统一时间线。
func CaseHTML(c model.CaseCorrelation) ([]byte, error) {
	var buf bytes.Buffer
	if err := caseTmpl.Execute(&buf, c); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

var caseTmpl = template.Must(template.New("case_report").Funcs(template.FuncMap{
	"join":        func(s []string) string { return strings.Join(s, "、") },
	"joinPorts":   joinUint32s,
	"label":       riskLabel,
	"caseDiagram": layoutCaseDiagram,
	"confLabel": func(c string) string {
		if c == model.PathEvidenced {
			return "有证据"
		}
		return "推测"
	},
	"dirLabel": func(d string) string {
		switch d {
		case "outbound":
			return "出站目标"
		case "inbound":
			return "入站来源"
		case "both":
			return "双向交互"
		default:
			return d
		}
	},
}).Parse(caseReportHTML))

func joinUint32s(ports []uint32) string {
	if len(ports) == 0 {
		return "-"
	}
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.FormatUint(uint64(p), 10)
	}
	return strings.Join(s, ", ")
}

const caseReportHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>Guardian 多主机案件关联报告</title>
<style>
  body { margin:0; padding:24px; background:#0b1220; color:#e5ecf6; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif; font-size:14px; line-height:1.6; }
  .wrap { max-width:1280px; margin:0 auto; }
  h1 { margin:0 0 6px; font-size:22px; color:#f8fafc; }
  h2 { margin:28px 0 12px; font-size:16px; color:#93c5fd; border-bottom:1px solid #1e293b; padding-bottom:6px; }
  .meta { color:#94a3b8; font-size:12px; margin-bottom:16px; }
  .narrative { background:#111c33; border-left:4px solid #3b82f6; padding:12px 16px; border-radius:6px; margin:14px 0; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin:16px 0; }
  .card { background:#111c33; border:1px solid #1e293b; border-radius:8px; padding:12px 14px; }
  .card .k { color:#94a3b8; font-size:12px; }
  .card .v { font-size:22px; font-weight:700; margin-top:4px; }
  .v.high { color:#f87171; }
  .v.med { color:#fbbf24; }
  .v.ok { color:#34d399; }
  .v.info { color:#60a5fa; }
  table { width:100%; border-collapse:collapse; background:#111c33; border-radius:8px; overflow:hidden; margin:10px 0 18px; }
  th, td { padding:8px 10px; border-bottom:1px solid #1e293b; text-align:left; vertical-align:top; word-break:break-word; }
  th { background:#0f172a; color:#94a3b8; font-weight:600; font-size:12px; }
  .badge { display:inline-block; padding:2px 7px; border-radius:999px; font-size:11px; font-weight:600; }
  .b-high { background:#451a1a; color:#fca5a5; }
  .b-medium { background:#422d10; color:#fde68a; }
  .b-low { background:#172554; color:#93c5fd; }
  .b-info { background:#1e293b; color:#cbd5e1; }
  .tag { display:inline-block; background:#1e293b; color:#93c5fd; border-radius:4px; padding:1px 6px; font-size:11px; margin:1px 3px 1px 0; }
  .gap { background:#1c1917; border-left:4px solid #d29228; padding:10px 14px; margin:8px 0; border-radius:6px; }
  .gap.err { border-left-color:#e05a56; }
  .diagram { background:#0f172a; border:1px solid #1e293b; border-radius:8px; padding:12px; overflow:auto; }
  .mono { font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace; font-size:12px; }
  .muted { color:#94a3b8; }
  details { margin:10px 0; }
  summary { cursor:pointer; color:#93c5fd; }
</style>
</head>
<body>
<div class="wrap">
  <h1>Guardian 多主机案件关联报告</h1>
  <div class="meta">生成时间：{{.GeneratedAt}}{{with .ToolVersion}} · 版本：{{.}}{{end}} · 关联时间窗：{{if gt .WindowHours 0}}{{.WindowHours}} 小时{{else}}不限{{end}}{{with .Summary.WindowStart}} · 时间线跨度：{{.}} ~ {{$.Summary.WindowEnd}}{{end}}</div>
  <div class="narrative">{{.Summary.Narrative}}</div>

  <div class="cards">
    <div class="card"><div class="k">纳入主机</div><div class="v info">{{.Summary.HostCount}}</div></div>
    <div class="card"><div class="k">高危 / 可疑总计</div><div class="v {{if gt .Summary.TotalHigh 0}}high{{else if gt .Summary.TotalMedium 0}}med{{else}}ok{{end}}">{{.Summary.TotalHigh}} / {{.Summary.TotalMedium}}</div></div>
    <div class="card"><div class="k">跨主机横向边（有证据）</div><div class="v {{if gt .Summary.LateralEdgeCount 0}}high{{else}}ok{{end}}">{{.Summary.LateralEdgeCount}}（{{.Summary.EvidencedEdgeCount}}）</div></div>
    <div class="card"><div class="k">多跳攻击路径</div><div class="v {{if gt .Summary.LateralChainCount 0}}high{{else}}ok{{end}}">{{.Summary.LateralChainCount}}</div></div>
    <div class="card"><div class="k">跨主机共享指标</div><div class="v {{if gt .Summary.SharedIndicatorCount 0}}med{{else}}ok{{end}}">{{.Summary.SharedIndicatorCount}}</div></div>
    <div class="card"><div class="k">未扫描内网对端</div><div class="v {{if gt .Summary.UnscannedPeerCount 0}}med{{else}}ok{{end}}">{{.Summary.UnscannedPeerCount}}</div></div>
    <div class="card"><div class="k">盲区与加载异常</div><div class="v {{if gt .Summary.GapCount 0}}med{{else}}ok{{end}}">{{.Summary.GapCount}}</div></div>
  </div>

  <h2>跨主机横向移动图谱与攻击路径</h2>
  {{if .LateralEdges}}
  <p class="muted">实线：有证据（观测到明确 IP/日志/连接匹配，不代表证明因果）；虚线：推测（单端命令行/配置引用，目标端未见对应日志）。</p>
  {{with caseDiagram .}}
  <div class="diagram">
    <svg xmlns="http://www.w3.org/2000/svg" width="{{.Width}}" height="{{.Height}}" viewBox="0 0 {{.Width}} {{.Height}}" role="img" aria-label="多主机横向移动图谱">
      <defs>
        <marker id="case-arrow" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
          <path d="M0,0 L7,3.5 L0,7 Z" fill="#94a3b8"/>
        </marker>
      </defs>
      {{range .Edges}}
      <path d="{{.D}}" fill="none" stroke="{{.Stroke}}" stroke-width="2" {{if eq .Confidence "inferred"}}stroke-dasharray="6 4"{{end}} marker-end="url(#case-arrow)">
        <title>{{.ID}} {{.FromLabel}} → {{.ToLabel}}（{{.Technique}}）· {{.Reason}}</title>
      </path>
      <text x="{{.LabelX}}" y="{{.LabelY}}" font-size="11" fill="#cbd5e1" text-anchor="middle">{{.ShortTech}}</text>
      {{end}}
      {{range .Nodes}}
      <g>
        <title>{{.ID}} · {{.Label}} · {{.SubLabel}}</title>
        <rect x="{{.X}}" y="{{.Y}}" width="180" height="58" rx="8" fill="{{.Fill}}" stroke="{{.Stroke}}" stroke-width="1.5"/>
        <text x="{{.X}}" y="{{.Y}}" dx="10" dy="23" font-size="13" font-weight="600" fill="#f8fafc">{{.Label}}</text>
        <text x="{{.X}}" y="{{.Y}}" dx="10" dy="43" font-size="11" fill="#94a3b8">{{.SubLabel}}</text>
      </g>
      {{end}}
    </svg>
  </div>
  {{end}}

  {{if .LateralChains}}
  <h3>多跳攻击路径（{{len .LateralChains}}）</h3>
  <table>
    <thead><tr><th>编号</th><th>风险</th><th>置信度</th><th>路径</th><th>边集合</th></tr></thead>
    <tbody>
    {{range .LateralChains}}
      <tr>
        <td class="mono">{{.ID}}</td>
        <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
        <td>{{confLabel .Confidence}}</td>
        <td>{{.Summary}}</td>
        <td class="mono">{{join .EdgeIDs}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{end}}

  <h3>横向移动边明细（{{len .LateralEdges}}）</h3>
  <table>
    <thead><tr><th>编号</th><th>来源 → 目标</th><th>方式</th><th>风险</th><th>置信度</th><th>账号 / IP / 端口</th><th>时间</th><th>判定依据与证据</th></tr></thead>
    <tbody>
    {{range .LateralEdges}}
      <tr>
        <td class="mono">{{.ID}}</td>
        <td><strong>{{.FromLabel}}</strong> → <strong>{{.ToLabel}}</strong></td>
        <td>{{.Technique}}</td>
        <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
        <td>{{confLabel .Confidence}}</td>
        <td class="mono">{{with .Account}}账号={{.}}<br>{{end}}{{with .SourceIP}}{{.}}{{end}}{{with .TargetIP}} → {{.}}{{end}}{{if gt .Port 0}}:{{.Port}}{{end}}</td>
        <td class="mono">{{with .FirstTime}}{{.}}{{if and $.WindowHours (ne $.WindowHours 0)}}{{end}}{{else}}-{{end}}</td>
        <td>
          <div>{{.Reason}}</div>
          {{if .Evidence}}<details><summary>查看 {{len .Evidence}} 条证据</summary><ul>{{range .Evidence}}<li><strong>{{.Hostname}}</strong> [{{.Source}}] {{.Detail}}{{with .Time}}（{{.}}）{{end}}</li>{{end}}</ul></details>{{end}}
        </td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <p class="muted">未识别到跨主机或外部入口横向移动边。{{if gt .Summary.GapCount 0}}请注意下方存在 {{.Summary.GapCount}} 处盲区提示，未见边不等于确认无横向。{{end}}</p>
  {{end}}

  <h2>跨主机共享指标与密码喷洒（{{len .SharedIndicators}}）</h2>
  {{if .SharedIndicators}}
  <table>
    <thead><tr><th>类型</th><th>风险</th><th>指标值</th><th>涉及主机</th><th>次数</th><th>摘要与证据</th></tr></thead>
    <tbody>
    {{range .SharedIndicators}}
      <tr>
        <td>{{.KindLabel}}</td>
        <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
        <td class="mono">{{.Value}}</td>
        <td>{{join .Hostnames}}</td>
        <td>{{.Count}}</td>
        <td>
          <div>{{.Detail}}</div>
          {{if .Evidence}}<details><summary>查看 {{len .Evidence}} 条证据</summary><ul>{{range .Evidence}}<li><strong>{{.Hostname}}</strong> [{{.Source}}] {{.Detail}}{{with .Time}}（{{.}}）{{end}}</li>{{end}}</ul></details>{{end}}
        </td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <p class="muted">未发现跨主机共享的可疑指标。</p>
  {{end}}

  <h2>主机清单与采集覆盖度（{{len .Hosts}}）</h2>
  <table>
    <thead><tr><th>ID</th><th>主机名</th><th>角色</th><th>系统 / 扫描时间</th><th>本机 IP</th><th>高危 / 可疑 / 关注</th><th>覆盖完整度</th></tr></thead>
    <tbody>
    {{range .Hosts}}
      <tr>
        <td class="mono">{{.ID}}</td>
        <td><strong>{{.Hostname}}</strong><div class="muted mono">{{.SourceFile}}</div></td>
        <td>{{.RoleLabel}}{{if .RoleReasons}}<div class="muted">{{join .RoleReasons}}</div>{{end}}</td>
        <td>{{.OS}} {{.Platform}}<div class="muted mono">{{.ScanTime}}</div></td>
        <td class="mono">{{if .LocalIPs}}{{join .LocalIPs}}{{else}}-{{end}}</td>
        <td><span class="badge b-high">{{.HighCount}}</span> <span class="badge b-medium">{{.MediumCount}}</span> <span class="badge b-low">{{.LowCount}}</span></td>
        <td>
          {{if or .Coverage.SkippedDims (gt .Coverage.TimeoutCount 0) (gt .Coverage.IncompleteSources 0) .Coverage.RuntimeWarning}}
            {{if .Coverage.SkippedDims}}<div>跳过维度：{{join .Coverage.SkippedDims}}</div>{{end}}
            {{if gt .Coverage.TimeoutCount 0}}<div>超时片段：{{.Coverage.TimeoutCount}}</div>{{end}}
            {{if gt .Coverage.IncompleteSources 0}}<div>未完整读取来源：{{.Coverage.IncompleteSources}}</div>{{end}}
            {{with .Coverage.RuntimeWarning}}<div>{{.}}</div>{{end}}
          {{else}}
            <span class="muted">完整{{with .Coverage.RuntimeScope}}（{{.}}）{{end}}</span>
          {{end}}
        </td>
      </tr>
    {{end}}
    </tbody>
  </table>

  {{if .UnscannedPeers}}
  <h2>未纳入扫描的可疑内网对端（{{len .UnscannedPeers}}）</h2>
  <table>
    <thead><tr><th>内网 IP</th><th>风险</th><th>方向</th><th>端口 / 协议</th><th>关联主机</th><th>线索说明</th></tr></thead>
    <tbody>
    {{range .UnscannedPeers}}
      <tr>
        <td class="mono"><strong>{{.IP}}</strong></td>
        <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
        <td>{{dirLabel .Direction}}</td>
        <td class="mono">{{joinPorts .Ports}} / {{join .Protocols}}</td>
        <td>{{join .SeenFromHostnames}}</td>
        <td>{{.Reason}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{end}}

  {{if .Gaps}}
  <h2>输入异常与采集盲区（{{len .Gaps}}）</h2>
  {{range .Gaps}}
  <div class="gap {{if eq .Scope "input"}}err{{end}}">
    <strong>{{if .Hostname}}{{.HostID}} · {{.Hostname}} · {{end}}{{.Scope}}</strong>：{{.Reason}}
    <div class="muted">{{.Impact}}</div>
  </div>
  {{end}}
  {{end}}

  <h2>案件级统一攻击时间线（{{len .Timeline}}）</h2>
  {{if .Timeline}}
  <table>
    <thead><tr><th>时间</th><th>主机</th><th>风险</th><th>类型</th><th>对象</th><th>详情</th><th>跨主机标签</th></tr></thead>
    <tbody>
    {{range .Timeline}}
      <tr>
        <td class="mono">{{.Time}}</td>
        <td><strong>{{.Hostname}}</strong> <span class="muted mono">({{.HostID}})</span></td>
        <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
        <td>{{.Kind}}</td>
        <td class="mono">{{.Summary}}</td>
        <td>{{.Detail}}</td>
        <td>{{range .CorrelationTags}}<span class="tag">{{.}}</span>{{end}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <p class="muted">暂无带时间戳的案件时间线事件。</p>
  {{end}}

  {{if .UntimedTimeline}}
  <details>
    <summary>无有效时间戳的时间线事件（{{len .UntimedTimeline}} 条，未混入时间轴排序）</summary>
    <table>
      <thead><tr><th>原始时间</th><th>主机</th><th>风险</th><th>类型</th><th>对象</th><th>详情</th></tr></thead>
      <tbody>
      {{range .UntimedTimeline}}
        <tr>
          <td class="mono">{{.Time}}</td>
          <td>{{.Hostname}} ({{.HostID}})</td>
          <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
          <td>{{.Kind}}</td>
          <td class="mono">{{.Summary}}</td>
          <td>{{.Detail}}</td>
        </tr>
      {{end}}
      </tbody>
    </table>
  </details>
  {{end}}
</div>
</body>
</html>
`
