package scan

import (
	"runtime"

	"guardian/model"
)

// buildCoverage 汇总本次扫描的维度覆盖情况。
func buildCoverage(opt ScanOptions, r *model.ScanResult) []model.CoverageItem {
	return buildCoverageFor(runtime.GOOS, opt, r)
}

func buildCoverageFor(goos string, opt ScanOptions, r *model.ScanResult) []model.CoverageItem {
	skipped := map[string]bool{
		"进程":       opt.SkipProcess,
		"中间件内存马":   opt.SkipProcess, // 内存马扫描建立在进程列表上，跳过进程即跳过它
		"网络连接":     opt.SkipNetwork,
		"自启/持久化":   opt.SkipPersistence,
		"账号安全":     opt.SkipAccounts,
		"日志审计":     opt.SkipEventLogs,
		"文件时间线":    opt.SkipFileTimeline,
		"Web 访问日志": opt.SkipWebLog,
		"命令历史":     opt.SkipCmdHistory,
		"系统命令完整性":  opt.SkipIntegrity,
		"规则引擎":     opt.SkipRules,
	}
	var notes []string
	if r != nil && !opt.SkipPersistence {
		notes = OptInNotes(goos)
	}
	return model.BuildCoverage(goos, r, skipped, notes)
}
