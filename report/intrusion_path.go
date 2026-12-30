package report

import (
	"fmt"
	"html/template"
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

func layoutIntrusionPath(g *model.IntrusionPathGraph) pathDiagram {
	d := pathDiagram{Height: 92}
	stageIndex := map[string]int{
		model.PathEntry: 0, model.PathPayload: 1, model.PathExecution: 2, model.PathPersistence: 3, model.PathImpact: 4,
	}
	rows := map[string]int{}
	nodes := make(map[string]pathDiagramNode, len(g.Nodes))
	for _, n := range g.Nodes {
		cell := pathDiagramNode{PathNode: n, X: 12 + 200*stageIndex[n.Stage], Y: 12 + 72*rows[n.Stage], Text: n.Label}
		if text := []rune(cell.Text); len(text) > 22 {
			cell.Text = string(text[:21]) + "…"
		}
		rows[n.Stage]++
		d.Height = max(d.Height, cell.Y+66)
		nodes[n.ID] = cell
		d.Nodes = append(d.Nodes, cell)
	}
	for _, e := range g.Edges {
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
		}
		d.Edges = append(d.Edges, pathDiagramEdge{PathEdge: e, D: curve})
	}
	return d
}

// AddIntrusionPathTemplate registers the shared inline report section.
func AddIntrusionPathTemplate(t *template.Template) (*template.Template, error) {
	return t.Funcs(template.FuncMap{
		"pathDiagram": layoutIntrusionPath,
		"pathSources": func(s []string) string { return strings.Join(s, "、") },
	}).Parse(intrusionPathTemplate)
}

const intrusionPathTemplate = `{{define "intrusionPath"}}
<h2>入侵路径还原</h2>
{{if not .}}<p>暂无路径还原数据。</p>{{else}}
<p>{{.Summary}}</p>
{{if .Nodes}}
<p>实线：有证据（观测值匹配，不等于证明因果）；虚线：推测（仅时间接近）。</p>
{{with pathDiagram .}}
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
{{if .Chains}}<h3>关联路径</h3><ul>{{range .Chains}}<li>{{range $i, $id := .NodeIDs}}{{if $i}} → {{end}}{{$id}}{{end}}</li>{{end}}</ul>{{end}}
<h3>逐步证据</h3>
<ol>{{range .Nodes}}<li><strong>{{.ID}} · {{.StageLabel}} · {{.Label}}</strong>（{{.Kind}}）{{with .Time}} · {{.}}{{end}}
<ul>{{range .Evidence}}<li>{{.Source}}：{{.Detail}}</li>{{end}}</ul></li>{{end}}</ol>
{{if .Edges}}<h3>关联依据</h3>
<ul>{{range .Edges}}<li><strong>{{.From}} → {{.To}} · {{.Label}}</strong>：{{.Reason}}
{{if .Evidence}}<ul>{{range .Evidence}}<li>{{.Source}}：{{.Detail}}</li>{{end}}</ul>{{end}}</li>{{end}}</ul>{{end}}
{{end}}
{{if .Gaps}}<h3>断链 / 缺日志</h3>
{{range .Gaps}}<div style="border-left:4px solid {{if .MissingSources}}#e05a56{{else}}#d29228{{end}};padding:0.5em 0.8em;margin:0.5em 0">
<strong>{{if .MissingSources}}缺日志/采集盲区{{else}}断链{{end}} · {{.StageLabel}}</strong>（{{.Between}}）：{{.Reason}}
{{with .MissingSources}}<div>缺失来源：{{pathSources .}}</div>{{end}}<div>{{.Impact}}</div>
</div>{{end}}
{{end}}
{{end}}
{{end}}`
