// Package collector 实现 Windows/Linux 应急排查的取证采集核心：
// 进程、网络连接、自启/持久化项，并对每一项做可疑度启发式评分。
package collector

// riskAccumulator 累加可疑分数与命中原因。
type riskAccumulator struct {
	score   int
	reasons []string
}

func (r *riskAccumulator) add(score int, reason string) {
	r.score += score
	if reason != "" {
		r.reasons = append(r.reasons, reason)
	}
}

// merge 并入另一处算好的分数与理由，用于把可独立测试的子判据（如 timestompSignals）
// 整体接进来，而不必把 riskAccumulator 传进去破坏子判据的纯函数性。
func (r *riskAccumulator) merge(score int, reasons []string) {
	r.score += score
	r.reasons = append(r.reasons, reasons...)
}

func (r *riskAccumulator) result() (RiskLevel, int, []string) {
	reasons := r.reasons
	if reasons == nil {
		reasons = []string{}
	}
	return levelFromScore(r.score), r.score, reasons
}

// 风险分级的分数边界。提成常量而不是留在 switch 里的字面量，是因为有判定逻辑
// 需要主动把结论压在某一级以下（例如「确认被混淆但没识别出意图」不该占 high），
// 那种代码必须引用同一个边界值——各写一个 60 的话，调阈值时压制逻辑会静默失效。
const (
	psRiskHighMin   = 60
	psRiskMediumMin = 30
)

func levelFromScore(score int) RiskLevel {
	switch {
	case score >= psRiskHighMin:
		return RiskHigh
	case score >= psRiskMediumMin:
		return RiskMedium
	case score > 0:
		return RiskLow
	default:
		return RiskInfo
	}
}
