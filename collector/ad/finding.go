package ad

import (
	"guardian/collector/shared"
	"guardian/model"
)

const Part = "域控专项排查"

func finding(category, name, location, user string, score int, reason string) model.PersistenceItem {
	var r shared.RiskAccumulator
	r.Add(score, reason)
	level, score, reasons := r.Result()
	return model.PersistenceItem{Category: category, Name: name, Location: location, User: user,
		RiskLevel: level, RiskScore: score, RiskReasons: reasons}
}
