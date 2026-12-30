package shared

import (
	"guardian/model"
	"strings"
)

// NewPersistItem 构造一个持久化项并按命令内容做可疑度评分。
func NewPersistItem(category, name, command, location, user string) model.PersistenceItem {
	item := model.PersistenceItem{
		Category: category,
		Name:     name,
		Command:  command,
		Location: location,
		User:     user,
	}
	var r RiskAccumulator
	lcmd := strings.ToLower(command)
	benign := isBenignSystemCron(lcmd)

	if hit, ok := MatchAny(lcmd, MinerNames); ok {
		r.Add(75, "命中挖矿/恶意家族特征: "+hit)
	}
	if hit, ok := MatchAny(lcmd, SuspiciousCmd); ok && !benign {
		r.Add(50, "含高危执行特征: "+strings.TrimSpace(hit))
	}
	if InTempDir(command) {
		r.Add(40, "从临时目录启动")
	}

	item.RiskLevel, item.RiskScore, item.RiskReasons = r.Result()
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

// BumpPersistence 在已评分的持久化项上追加额外分数与原因（用于非默认 Winlogon、ld.so.preload 等强信号）。
func BumpPersistence(item model.PersistenceItem, extraScore int, reason string) model.PersistenceItem {
	item.RiskScore += extraScore
	if reason != "" {
		item.RiskReasons = append(item.RiskReasons, reason)
	}
	item.RiskLevel = LevelFromScore(item.RiskScore)
	return item
}

// ScoredPersistence 用 RiskAccumulator 的累计结果构造 model.PersistenceItem（把本批取证模块桥接到统一持久化结构）。
func ScoredPersistence(category, name, command, location string, r RiskAccumulator) model.PersistenceItem {
	lvl, score, reasons := r.Result()
	return model.PersistenceItem{
		Category:    category,
		Name:        name,
		Command:     command,
		Location:    location,
		RiskLevel:   lvl,
		RiskScore:   score,
		RiskReasons: reasons,
	}
}
