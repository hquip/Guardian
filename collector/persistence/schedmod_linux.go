//go:build linux

package persistence

import (
	"path/filepath"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectSchedAndModules 补全计划任务持久化（并入「自启/持久化」维度）：at 一次性任务。
// 说明：systemd .timer 由 collectSystemd 覆盖、内核模块由 rootkit_linux.go 覆盖，这里不重复。
func CollectSchedAndModules() []model.PersistenceItem {
	return collectAtJobs()
}

// collectAtJobs 扫描 at/atd 一次性任务（攻击者用 at 做一次性定时拉起，比 cron 更易被忽略）。
func collectAtJobs() []model.PersistenceItem {
	dirs := []string{"/var/spool/cron/atjobs", "/var/spool/at", "/var/spool/atjobs"}
	var out []model.PersistenceItem
	for _, d := range dirs {
		for _, p := range shared.GlobFiles(d) {
			base := filepath.Base(p)
			if strings.HasPrefix(base, ".") {
				continue
			}
			var r shared.RiskAccumulator
			r.Add(20, "存在 at 一次性计划任务（核实是否攻击者定时拉起）")
			body := shared.ReadFileLimit(p, 4096)
			if hit, ok := shared.MatchAny(strings.ToLower(body), shared.SuspiciousCmd); ok {
				r.Add(45, "at 任务含高危特征: "+strings.TrimSpace(hit))
			}
			if mt, _, ok := shared.FileTimes(p); ok && shared.WithinDays(mt, shared.ForensicRecentDays) {
				r.Add(15, "at 任务近期创建("+shared.FmtTime(mt)+")")
			}
			out = append(out, shared.ScoredPersistence("at任务", base, shared.FirstLine(body), p, r))
		}
	}
	return out
}

// firstLine 已下沉到 runtimeenv_parse.go（不带平台标签，两侧共用）。
