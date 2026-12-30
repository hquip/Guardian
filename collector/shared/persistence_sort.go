package shared

import (
	"guardian/model"
)

// sortPersistence 按风险分降序排列。
func SortPersistence(items []model.PersistenceItem) []model.PersistenceItem {
	for i := 1; i < len(items); i++ {
		for j := i; j > 0 && items[j].RiskScore > items[j-1].RiskScore; j-- {
			items[j], items[j-1] = items[j-1], items[j]
		}
	}
	return items
}
