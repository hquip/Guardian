// Package replay measures Guardian's detection against offline fixtures.
package replay

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"text/tabwriter"

	"guardian/model"
)

type CaseKind string

const (
	CaseAttack CaseKind = "attack"
	CaseBenign CaseKind = "benign"
)

type Finding struct {
	Title    string          `json:"title"`
	Category string          `json:"category"`
	Detail   string          `json:"detail"`
	Severity model.RiskLevel `json:"severity"`
}

type Case struct {
	ID           string
	Name         string
	Category     string
	Tactic       string
	Kind         CaseKind
	MinSeverity  model.RiskLevel
	ExpectSubstr string
	Run          func(tmpDir string) ([]Finding, error)
}

type CaseResult struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Category   string    `json:"category"`
	Tactic     string    `json:"tactic,omitempty"`
	Kind       CaseKind  `json:"kind"`
	Detected   bool      `json:"detected"`
	FalseAlarm bool      `json:"falseAlarm"`
	Findings   []Finding `json:"findings"`
	Error      string    `json:"error,omitempty"`
}

type CategoryMetrics struct {
	Category        string  `json:"category"`
	AttackCases     int     `json:"attackCases"`
	DetectedAttacks int     `json:"detectedAttacks"`
	BenignCases     int     `json:"benignCases"`
	FalseAlarms     int     `json:"falseAlarms"`
	Errors          int     `json:"errors"`
	DetectionRate   float64 `json:"detectionRate"`
	FalseAlarmRate  float64 `json:"falseAlarmRate"`
}

type Report struct {
	Overall    CategoryMetrics   `json:"overall"`
	Categories []CategoryMetrics `json:"categories"`
	Results    []CaseResult      `json:"results"`
}

type Suite struct {
	Cases []Case
}

func (s Suite) Run() Report {
	r := Report{
		Overall:    CategoryMetrics{Category: "Overall"},
		Categories: []CategoryMetrics{},
		Results:    make([]CaseResult, 0, len(s.Cases)),
	}
	categories := make(map[string]*CategoryMetrics)
	for _, c := range s.Cases {
		result := c.run()
		r.Results = append(r.Results, result)
		r.Overall.add(result)
		if categories[c.Category] == nil {
			categories[c.Category] = &CategoryMetrics{Category: c.Category}
		}
		categories[c.Category].add(result)
	}
	for _, metrics := range categories {
		r.Categories = append(r.Categories, *metrics)
	}
	sort.Slice(r.Categories, func(i, j int) bool {
		return r.Categories[i].Category < r.Categories[j].Category
	})
	return r
}

func (c Case) run() CaseResult {
	r := CaseResult{ID: c.ID, Name: c.Name, Category: c.Category, Tactic: c.Tactic, Kind: c.Kind}
	if c.Kind != CaseAttack && c.Kind != CaseBenign {
		r.Error = fmt.Sprintf("unknown case kind %q", c.Kind)
		return r
	}
	if c.Run == nil {
		r.Error = "case has no runner"
		return r
	}
	minimum := c.MinSeverity
	if minimum == "" {
		minimum = model.RiskInfo
		if c.Kind == CaseBenign {
			minimum = model.RiskMedium
		}
	}
	if riskRank(minimum) == 0 {
		r.Error = fmt.Sprintf("unknown minimum severity %q", minimum)
		return r
	}
	dir, err := os.MkdirTemp("", "guardian-replay-")
	if err != nil {
		r.Error = err.Error()
		return r
	}
	r.Findings, err = c.Run(dir)
	cleanupErr := os.RemoveAll(dir)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	if cleanupErr != nil {
		r.Error = cleanupErr.Error()
		return r
	}
	expect := strings.ToLower(c.ExpectSubstr)
	for _, finding := range r.Findings {
		if riskRank(finding.Severity) < riskRank(minimum) {
			continue
		}
		if c.Kind == CaseBenign {
			r.FalseAlarm = true
			break
		}
		if expect == "" || strings.Contains(strings.ToLower(finding.Title+" "+finding.Category+" "+finding.Detail), expect) {
			r.Detected = true
			break
		}
	}
	return r
}

func riskRank(level model.RiskLevel) int {
	switch level {
	case model.RiskHigh:
		return 4
	case model.RiskMedium:
		return 3
	case model.RiskLow:
		return 2
	case model.RiskInfo:
		return 1
	default:
		return 0
	}
}

func (m *CategoryMetrics) add(r CaseResult) {
	if r.Error != "" {
		m.Errors++
	}
	switch r.Kind {
	case CaseAttack:
		m.AttackCases++
		if r.Detected {
			m.DetectedAttacks++
		}
		m.DetectionRate = float64(m.DetectedAttacks) / float64(m.AttackCases) * 100
	case CaseBenign:
		m.BenignCases++
		if r.FalseAlarm {
			m.FalseAlarms++
		}
		m.FalseAlarmRate = float64(m.FalseAlarms) / float64(m.BenignCases) * 100
	}
}

func (r Report) FormatText() string {
	var out strings.Builder
	fmt.Fprintln(&out, "Guardian attack replay")
	w := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "Category\tDetected/Attacks\tDetection Rate\tFalse Alarms/Benign\tFalse Alarm Rate\tErrors")
	printMetrics := func(m CategoryMetrics) {
		fmt.Fprintf(w, "%s\t%d/%d\t%.2f%%\t%d/%d\t%.2f%%\t%d\n", m.Category,
			m.DetectedAttacks, m.AttackCases, m.DetectionRate, m.FalseAlarms, m.BenignCases, m.FalseAlarmRate, m.Errors)
	}
	printMetrics(r.Overall)
	for _, m := range r.Categories {
		printMetrics(m)
	}
	w.Flush()
	for _, result := range r.Results {
		switch {
		case result.Error != "":
			fmt.Fprintf(&out, "ERROR %s (%s): %s\n", result.ID, result.Name, result.Error)
		case result.Kind == CaseAttack && !result.Detected:
			fmt.Fprintf(&out, "MISS %s (%s)\n", result.ID, result.Name)
		case result.FalseAlarm:
			fmt.Fprintf(&out, "FALSE ALARM %s (%s)\n", result.ID, result.Name)
		}
	}
	return out.String()
}

func (r Report) FormatJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}
