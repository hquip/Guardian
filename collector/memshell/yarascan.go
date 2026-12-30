package memshell

import "guardian/model"

func YaraScanDir(root string) []model.RuleHitItem {
	return YaraScanDirWithRules(root, AllRules(), model.SourceScope{})
}

func YaraScanDirWithRules(root string, rules []ScanRule, scope model.SourceScope) []model.RuleHitItem {
	return scanRuleFiles([]string{root}, rules, true, 300000, 3000, scope)
}
