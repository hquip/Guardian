package scan

import (
	"strconv"
	"strings"

	"guardian/model"
)

// DiffReport 两次扫描之间的「新增」项，用于持续监控攻击者新动作。
type DiffReport struct {
	HasPrev    bool                     `json:"hasPrev"`
	NewProcs   []model.ProcessInfo      `json:"newProcs"`
	NewConns   []model.Connection       `json:"newConns"`
	NewPersist []model.PersistenceItem  `json:"newPersist"`
	NewFiles   []model.FileTimelineItem `json:"newFiles"`
	NewAccts   []model.AccountItem      `json:"newAccts"`
}

// Count 返回新增项总数。
func (d DiffReport) Count() int {
	return len(d.NewProcs) + len(d.NewConns) + len(d.NewPersist) + len(d.NewFiles) + len(d.NewAccts)
}

func diffRisk(l model.RiskLevel) bool { return l == model.RiskHigh || l == model.RiskMedium }

// Diff 比对 prev→cur，返回 cur 中新出现的项（进程/连接仅取风险项以降噪；
// 持久化/文件/账号本就是筛选项，新增即纳入）。
func Diff(prev, cur model.ScanResult) DiffReport {
	d := DiffReport{HasPrev: true}

	seen := map[string]bool{}
	for _, p := range prev.Processes {
		seen[procKey(p)] = true
	}
	for _, p := range cur.Processes {
		if diffRisk(p.RiskLevel) && !seen[procKey(p)] {
			d.NewProcs = append(d.NewProcs, p)
		}
	}

	seen = map[string]bool{}
	for _, c := range prev.Connections {
		seen[connKey(c)] = true
	}
	for _, c := range cur.Connections {
		if diffRisk(c.RiskLevel) && !seen[connKey(c)] {
			d.NewConns = append(d.NewConns, c)
		}
	}

	seen = map[string]bool{}
	for _, p := range prev.Persistence {
		seen[persistKey(p)] = true
	}
	for _, p := range cur.Persistence {
		if !seen[persistKey(p)] {
			d.NewPersist = append(d.NewPersist, p)
		}
	}

	seen = map[string]bool{}
	for _, f := range prev.FileTimeline {
		seen[f.Path] = true
	}
	for _, f := range cur.FileTimeline {
		if !seen[f.Path] {
			d.NewFiles = append(d.NewFiles, f)
		}
	}

	seen = map[string]bool{}
	for _, a := range prev.Accounts {
		seen[a.Username] = true
	}
	for _, a := range cur.Accounts {
		if !seen[a.Username] {
			d.NewAccts = append(d.NewAccts, a)
		}
	}

	return d
}

func procKey(p model.ProcessInfo) string {
	return strings.ToLower(p.Name + "|" + p.Exe + "|" + p.Cmdline)
}

func connKey(c model.Connection) string {
	return c.RemoteAddr + ":" + strconv.Itoa(int(c.RemotePort)) + "|" + c.ProcessName
}

func persistKey(p model.PersistenceItem) string {
	return p.Category + "|" + p.Name + "|" + p.Command
}
