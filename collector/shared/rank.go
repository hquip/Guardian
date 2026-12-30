package shared

import "guardian/model"

func RiskRank(l model.RiskLevel) int {
	switch l {
	case model.RiskHigh:
		return 3
	case model.RiskMedium:
		return 2
	case model.RiskLow:
		return 1
	default:
		return 0
	}
}
