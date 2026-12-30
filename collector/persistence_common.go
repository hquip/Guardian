package collector

import "strings"

// newPersistItem 构造一个持久化项并按命令内容做可疑度评分。
func newPersistItem(category, name, command, location, user string) PersistenceItem {
	item := PersistenceItem{
		Category: category,
		Name:     name,
		Command:  command,
		Location: location,
		User:     user,
	}
	var r riskAccumulator
	lcmd := strings.ToLower(command)
	benign := isBenignSystemCron(lcmd)

	if hit, ok := matchAny(lcmd, minerNames); ok {
		r.add(75, "命中挖矿/恶意家族特征: "+hit)
	}
	if hit, ok := matchAny(lcmd, suspiciousCmd); ok && !benign {
		r.add(50, "含高危执行特征: "+strings.TrimSpace(hit))
	}
	if inTempDir(command) {
		r.add(40, "从临时目录启动")
	}

	item.RiskLevel, item.RiskScore, item.RiskReasons = r.result()
	return item
}

// isBenignSystemCron 识别系统自带的标准计划任务（certbot 续证、apt、随机延迟 idiom 等），
// 这些命令里的 perl/sleep 等属正常用法，避免把它们误报为高危执行特征。
func isBenignSystemCron(lcmd string) bool {
	switch {
	case strings.Contains(lcmd, "certbot") && strings.Contains(lcmd, "renew"):
		return true
	case strings.Contains(lcmd, "perl -e") && strings.Contains(lcmd, "sleep int(rand"):
		return true // certbot/apt 等的随机延迟 idiom
	case strings.Contains(lcmd, "/usr/lib/apt/apt.systemd.daily"):
		return true
	}
	return false
}

// bump 在已评分的持久化项上追加额外分数与原因（用于非默认 Winlogon、ld.so.preload 等强信号）。
func bump(item PersistenceItem, extraScore int, reason string) PersistenceItem {
	item.RiskScore += extraScore
	if reason != "" {
		item.RiskReasons = append(item.RiskReasons, reason)
	}
	item.RiskLevel = levelFromScore(item.RiskScore)
	return item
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
