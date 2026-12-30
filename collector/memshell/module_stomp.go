package memshell

import (
	"fmt"
	"strings"
)

type ModuleStompHit struct {
	ModulePath                       string
	BaseAddr                         uint64
	PrivateExecPages, TotalExecPages int
	Reason                           string
}

func AnalyzeModuleStomping(hits []ModuleStompHit) ([]string, int) {
	var reasons []string
	score := 0
	for _, hit := range hits {
		if hit.ModulePath == "" {
			continue
		}
		reasonKey := strings.ToLower(hit.Reason)
		label := WinStompSignal
		switch {
		case strings.Contains(reasonKey, "mismatch") && (strings.Contains(reasonKey, ".text") || strings.Contains(reasonKey, "entry")):
			score = max(score, 70)
		case hit.PrivateExecPages >= 8 && hit.TotalExecPages >= hit.PrivateExecPages &&
			float64(hit.PrivateExecPages)/float64(hit.TotalExecPages) >= 0.5:
			score = max(score, 30)
			label = "映像页权限异常"
		case strings.Contains(reasonKey, "rwx"):
			score = max(score, 25)
			label = "映像页权限异常"
		default:
			continue
		}
		reason := hit.Reason
		if reason == "" {
			reason = "大量有效的可执行映像页已私有化"
		}
		reasons = append(reasons, fmt.Sprintf("%s: %s @ 0x%x；私有/采样执行页 %d/%d；%s",
			label, hit.ModulePath, hit.BaseAddr, hit.PrivateExecPages, hit.TotalExecPages, reason))
		if len(reasons) == 8 {
			break
		}
	}
	return reasons, score
}

const WinStompSignal = "模块踩踏"
