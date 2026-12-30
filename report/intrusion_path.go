package report

import (
	"fmt"
	"html/template"
	"regexp"
	"sort"
	"strings"

	"guardian/model"
)

type pathDiagramNode struct {
	model.PathNode
	X, Y int
	Text string
}

type pathDiagramEdge struct {
	model.PathEdge
	D string
}

type pathDiagram struct {
	Nodes  []pathDiagramNode
	Edges  []pathDiagramEdge
	Height int
}

type pathReport struct {
	Linked, Unlinked []model.PathNode
	Links, Context   []model.PathEdge
}

type pathSourcePreview struct {
	Names, Groups []string
	Other         int
}

var pathProcExeSource = regexp.MustCompile(`^/proc/[0-9]+/exe$`)
var pathMemorySource = regexp.MustCompile(`\(pid=[0-9]+\) 内存扫描$`)

func summarizePathSources(sources []string) pathSourcePreview {
	const previewLimit = 5
	var preview pathSourcePreview
	var logs, other []string
	var exe, memory int
	for _, source := range sources {
		switch {
		case pathProcExeSource.MatchString(source):
			exe++
		case pathMemorySource.MatchString(source):
			memory++
		case strings.Contains(source, "/var/log/") || strings.Contains(strings.ToLower(source), "auditd"):
			logs = append(logs, source)
		default:
			other = append(other, source)
		}
	}
	names := append(logs, other...)
	preview.Names = names[:min(len(names), previewLimit)]
	preview.Other = len(names) - len(preview.Names)
	if exe > 0 {
		preview.Groups = append(preview.Groups, fmt.Sprintf("/proc/*/exe：%d 个进程的可执行文件链接未能读取", exe))
	}
	if memory > 0 {
		preview.Groups = append(preview.Groups, fmt.Sprintf("进程内存扫描：%d 个进程未完整采集", memory))
	}
	return preview
}

func splitPathReport(g *model.IntrusionPathGraph) pathReport {
	var view pathReport
	linked := make(map[string]bool)
	for _, e := range g.Edges {
		if e.Context {
			view.Context = append(view.Context, e)
		} else {
			view.Links = append(view.Links, e)
			linked[e.From], linked[e.To] = true, true
		}
	}
	for _, n := range g.Nodes {
		if linked[n.ID] {
			view.Linked = append(view.Linked, n)
		} else {
			view.Unlinked = append(view.Unlinked, n)
		}
	}
	return view
}

func layoutIntrusionPath(g *model.IntrusionPathGraph) pathDiagram {
	d := pathDiagram{Height: 92}
	stageIndex := map[string]int{
		model.PathEntry: 0, model.PathPayload: 1, model.PathExecution: 2, model.PathPersistence: 3, model.PathImpact: 4,
	}
	rows := map[string]int{}
	nodes := make(map[string]pathDiagramNode, len(g.Nodes))
	for _, n := range orderPathDiagramNodes(g) {
		cell := pathDiagramNode{PathNode: n, X: 12 + 200*stageIndex[n.Stage], Y: 24 + 72*rows[n.Stage], Text: n.Label}
		if text := []rune(cell.Text); len(text) > 22 {
			cell.Text = string(text[:21]) + "…"
		}
		rows[n.Stage]++
		d.Height = max(d.Height, cell.Y+66)
		nodes[n.ID] = cell
		d.Nodes = append(d.Nodes, cell)
	}
	for _, e := range g.Edges {
		if e.Context {
			continue
		}
		a, okA := nodes[e.From]
		b, okB := nodes[e.To]
		if !okA || !okB {
			continue
		}
		x1, y1, x2, y2 := a.X+160, a.Y+26, b.X-4, b.Y+26
		mid := (x1 + x2) / 2
		curve := fmt.Sprintf("M%d,%d C%d,%d %d,%d %d,%d", x1, y1, mid, y1, mid, y2, x2, y2)
		if a.X == b.X {
			curve = fmt.Sprintf("M%d,%d C%d,%d %d,%d %d,%d", x1, y1, x1+29, y1, x1+29, y2, x1+4, y2)
		} else if b.X-a.X > 200 {
			lane := min(a.Y, b.Y) - 8
			curve = fmt.Sprintf("M%d,%d H%d V%d H%d V%d H%d", x1, y1, x1+12, lane, x2-12, y2, x2)
		}
		d.Edges = append(d.Edges, pathDiagramEdge{PathEdge: e, D: curve})
	}
	return d
}

func orderPathDiagramNodes(g *model.IntrusionPathGraph) []model.PathNode {
	stageByID := make(map[string]string, len(g.Nodes))
	for _, n := range g.Nodes {
		stageByID[n.ID] = n.Stage
	}
	type rankedChain struct {
		ids    []string
		stages int
	}
	ordered := make([]rankedChain, 0, len(g.Chains))
	for _, chain := range g.Chains {
		for _, route := range append([][]string{chain.NodeIDs}, chain.Branches...) {
			stages := make(map[string]bool)
			for _, id := range route {
				stages[stageByID[id]] = true
			}
			ordered = append(ordered, rankedChain{route, len(stages)})
		}
	}
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].stages > ordered[j].stages })
	rank := make(map[string]int)
	for i, chain := range ordered {
		for _, id := range chain.ids {
			if _, found := rank[id]; !found {
				rank[id] = i
			}
		}
	}
	for _, n := range g.Nodes {
		if _, found := rank[n.ID]; !found {
			rank[n.ID] = len(ordered)
		}
	}
	result := append([]model.PathNode(nil), g.Nodes...)
	sort.SliceStable(result, func(i, j int) bool { return rank[result[i].ID] < rank[result[j].ID] })
	return result
}

// AddIntrusionPathTemplate registers the shared inline report section.
func AddIntrusionPathTemplate(t *template.Template) (*template.Template, error) {
	return t.Funcs(template.FuncMap{
		"pathDiagram": func(g *model.IntrusionPathGraph, view pathReport) pathDiagram {
			return layoutIntrusionPath(&model.IntrusionPathGraph{Nodes: view.Linked, Edges: view.Links, Chains: g.Chains})
		},
		"pathReport":        splitPathReport,
		"pathSourcePreview": summarizePathSources,
		"pathSources":       func(s []string) string { return strings.Join(s, "、") },
	}).Parse(intrusionPathTemplate)
}

const intrusionPathTemplate = `{{define "intrusionPath"}}
<h2>入侵路径还原</h2>
{{if not .}}<p>暂无路径还原数据。</p>{{else}}
<p>{{.Summary}}</p>
{{$view := pathReport .}}
{{if $view.Linked}}
<p>实线：有证据（观测值匹配，不等于证明因果）；虚线：推测（间接线索，不足以核实关联）。</p>
{{with pathDiagram . $view}}
<div style="overflow:auto">
<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="{{.Height}}" viewBox="0 0 1000 {{.Height}}" role="img" aria-label="单机入侵路径图">
<defs><marker id="intrusion-arrow" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto"><path d="M0,0 L6,3 L0,6 Z" fill="#64748b"/></marker></defs>
{{range .Edges}}<path d="{{.D}}" fill="none" stroke="#64748b" stroke-width="2" {{if eq .Confidence "inferred"}}stroke-dasharray="6 4"{{end}} marker-end="url(#intrusion-arrow)"><title>{{.From}} → {{.To}}：{{.Label}} · {{.Reason}}</title></path>{{end}}
{{range .Nodes}}<svg x="{{.X}}" y="{{.Y}}" width="160" height="52">
<title>{{.ID}} · {{.Label}}</title>
<rect x="0.5" y="0.5" width="159" height="51" rx="6" fill="#172b46" stroke="#64748b"/>
<text x="9" y="18" font-size="12" fill="#dbeafe">{{.ID}} · {{.StageLabel}}</text>
<text x="9" y="38" font-size="12" fill="#fff">{{.Text}}</text>
</svg>{{end}}
</svg>
</div>
{{end}}
{{if .Chains}}<h3>关联路径</h3><ol>{{range .Chains}}<li>{{template "intrusionRoute" .NodeIDs}}
{{if .Branches}}<ul>{{range .Branches}}<li>分支：{{template "intrusionRoute" .}}</li>{{end}}</ul>{{end}}</li>{{end}}</ol>{{end}}
<h3>逐步证据</h3>
{{template "intrusionObservations" $view.Linked}}
<h3>关联依据</h3>
{{template "intrusionLinks" $view.Links}}
{{end}}
{{if or $view.Unlinked $view.Context}}
<details style="margin:1em 0"><summary>未纳入路径的线索（{{len $view.Unlinked}} 个观测点，{{len $view.Context}} 条上下文关联）</summary>
<p>单独发现、进程谱系、没有高危线索的匹配及未获证据支持的时间推测保留供核查，不计为入侵路径。</p>
{{if $view.Unlinked}}{{template "intrusionObservations" $view.Unlinked}}{{end}}
{{if $view.Context}}{{template "intrusionLinks" $view.Context}}{{end}}
</details>
{{end}}
{{if .Gaps}}<h3>断链 / 缺日志</h3>
{{range .Gaps}}<div style="border-left:4px solid {{if .MissingSources}}#e05a56{{else}}#d29228{{end}};padding:0.5em 0.8em;margin:0.5em 0">
<strong>{{if .MissingSources}}缺日志/采集盲区{{else}}断链{{end}} · {{.StageLabel}}</strong>（{{.Between}}）
{{if .MissingSources}}
{{with pathSourcePreview .MissingSources}}
{{with .Names}}<div><strong>缺失来源：</strong>{{pathSources .}}</div>{{end}}
{{range .Groups}}<div>{{.}}</div>{{end}}
{{if .Other}}<div>另有 {{.Other}} 个来源，见明细。</div>{{end}}
{{end}}
<details><summary>查看全部 {{len .MissingSources}} 个来源及原因</summary>
<ul>{{range .MissingSources}}<li>{{.}}</li>{{end}}</ul>{{with .Reason}}<div>{{.}}</div>{{end}}
</details>
{{else}}<div>{{.Reason}}</div>{{end}}
<div>{{.Impact}}</div>
</div>{{end}}
{{end}}
{{end}}
{{end}}
{{define "intrusionRoute"}}{{range $i, $id := .}}{{if $i}} → {{end}}{{$id}}{{end}}{{end}}
{{define "intrusionObservations"}}<ol>{{range .}}<li><strong>{{.ID}} · {{.StageLabel}} · {{.Label}}</strong>（{{.Kind}}）{{with .Time}} · {{.}}{{end}}
<ul>{{range .Evidence}}<li>{{.Source}}：{{.Detail}}</li>{{end}}</ul></li>{{end}}</ol>{{end}}
{{define "intrusionLinks"}}<ul>{{range .}}<li><strong>{{.From}} → {{.To}} · {{.Label}}</strong>：{{.Reason}}
{{if .Evidence}}<ul>{{range .Evidence}}<li>{{.Source}}：{{.Detail}}</li>{{end}}</ul>{{end}}</li>{{end}}</ul>{{end}}`
