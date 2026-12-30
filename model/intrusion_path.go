package model

const (
	PathEntry       = "entry"
	PathPayload     = "payload"
	PathExecution   = "execution"
	PathPersistence = "persistence"
	PathImpact      = "impact"
	PathEvidenced   = "evidenced"
	PathInferred    = "inferred"
)

type IntrusionPathGraph struct {
	Nodes   []PathNode       `json:"nodes"`
	Edges   []PathEdge       `json:"edges"`
	Gaps    []PathGap        `json:"gaps"`
	Chains  []IntrusionChain `json:"chains"`
	Summary string           `json:"summary"`
}

type PathNode struct {
	ID         string         `json:"id"`
	Stage      string         `json:"stage"`
	StageLabel string         `json:"stageLabel"`
	Kind       string         `json:"kind"`
	Label      string         `json:"label"`
	Time       string         `json:"time"`
	Unix       int64          `json:"unix"`
	RiskLevel  RiskLevel      `json:"riskLevel"`
	Evidence   []PathEvidence `json:"evidence"`
}

type PathEvidence struct {
	Source string `json:"source"`
	Detail string `json:"detail"`
}

type PathEdge struct {
	From       string         `json:"from"`
	To         string         `json:"to"`
	Relation   string         `json:"relation"`
	Label      string         `json:"label"`
	Confidence string         `json:"confidence"`
	Reason     string         `json:"reason"`
	Evidence   []PathEvidence `json:"evidence"`
}

type PathGap struct {
	Stage          string   `json:"stage"`
	StageLabel     string   `json:"stageLabel"`
	Between        string   `json:"between"`
	Reason         string   `json:"reason"`
	MissingSources []string `json:"missingSources"`
	Impact         string   `json:"impact"`
}

// IntrusionChain is an ordered, connected route through the graph.
type IntrusionChain struct {
	NodeIDs []string `json:"nodeIds"`
}
