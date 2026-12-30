package scan

import (
	"guardian/model"
)

// mergeRescanSources 用新一轮快速重采的来源状态替换被重采维度的旧记录，其余维度原样保留。
func mergeRescanSources(old, fresh []model.SourceStatus, dims []string) []model.SourceStatus {
	drop := make(map[string]bool, len(dims))
	for _, d := range dims {
		drop[d] = true
	}
	out := make([]model.SourceStatus, 0, len(old)+len(fresh))
	for _, s := range old {
		if !drop[s.Dimension] {
			out = append(out, s)
		}
	}
	out = append(out, fresh...)
	if len(out) == 0 {
		return nil
	}
	return out
}
