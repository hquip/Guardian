package collector

import "guardian/collector/shared"

func newPersistItem(category, name, command, location, user string) PersistenceItem {
	return shared.NewPersistItem(category, name, command, location, user)
}

func bump(item PersistenceItem, extraScore int, reason string) PersistenceItem {
	return shared.BumpPersistence(item, extraScore, reason)
}

// sortPersistence 按风险分降序排列。
func sortPersistence(items []PersistenceItem) []PersistenceItem {
	for i := 1; i < len(items); i++ {
		for j := i; j > 0 && items[j].RiskScore > items[j-1].RiskScore; j-- {
			items[j], items[j-1] = items[j-1], items[j]
		}
	}
	return items
}
