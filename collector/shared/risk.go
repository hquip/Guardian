// Package collector 实现 Windows/Linux 应急排查的取证采集核心：
// 进程、网络连接、自启/持久化项，并对每一项做可疑度启发式评分。
package shared

import "guardian/model"

// riskAccumulator 累加可疑分数与命中原因。
type RiskAccumulator struct {
	Score   int
	Reasons []string
}

func (r *RiskAccumulator) Add(Score int, reason string) {
	r.Score += Score
	if reason != "" {
		r.Reasons = append(r.Reasons, reason)
	}
}

// merge 并入另一处算好的分数与理由，用于把可独立测试的子判据（如 timestompSignals）
// 整体接进来，而不必把 riskAccumulator 传进去破坏子判据的纯函数性。
func (r *RiskAccumulator) Merge(Score int, Reasons []string) {
	r.Score += Score
	r.Reasons = append(r.Reasons, Reasons...)
}

func (r *RiskAccumulator) Result() (model.RiskLevel, int, []string) {
	Reasons := r.Reasons
	if Reasons == nil {
		Reasons = []string{}
	}
	return LevelFromScore(r.Score), r.Score, Reasons
}

// 风险分级的分数边界。提成常量而不是留在 switch 里的字面量，是因为有判定逻辑
// 需要主动把结论压在某一级以下（例如「确认被混淆但没识别出意图」不该占 high），
// 那种代码必须引用同一个边界值——各写一个 60 的话，调阈值时压制逻辑会静默失效。
const (
	RiskHighMin   = 60
	RiskMediumMin = 30
)

func LevelFromScore(Score int) model.RiskLevel {
	switch {
	case Score >= RiskHighMin:
		return model.RiskHigh
	case Score >= RiskMediumMin:
		return model.RiskMedium
	case Score > 0:
		return model.RiskLow
	default:
		return model.RiskInfo
	}
}
