//go:build linux

package forensics

import (
	"path/filepath"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
	"guardian/rules"
)

// CollectEventLogs 在 Linux 上做「日志/痕迹审计」：解析 auth.log/secure 的登录与提权记录、
// 各用户 .bash_history 里的可疑命令，以及 wtmp/btmp 登录会话取证，统一汇入跨平台的 EventLogs 维度。
// days 控制时间窗（用户在 Web 端可选 7/30/90 天）。
func CollectEventLogs(days int) []model.EventLogItem {
	return CollectEventLogsObserved(days, nil)
}

func CollectEventLogsObserved(days int, observe rules.SigmaObserver) []model.EventLogItem {
	var out []model.EventLogItem
	out = append(out, collectAuthLog(days, observe)...)
	out = append(out, collectBashHistory()...)
	out = append(out, CollectLoginSessions(days)...)
	out = append(out, collectAuditLog(days, observe)...)
	out = append(out, collectJournalAuth(days, observe)...)
	SortLinuxEventLogs(out)
	out = ApplyEventLogCap(out, EventLogMaxLinux)

	// 以下两项在上面的条数上限之外追加，与 Windows 侧 CollectEventLogs 的处理一致。
	//
	// 理由是量级不对等：认证日志能有几万条，而这两项只报命中判定的那几条。混进去
	// 参与排序截断，等于让爆破日志把它们整批挤掉——而它们恰恰是最难替代的物证。
	// 回收站删除记录不传 days 也是同一类考虑：它不是滚动日志，一个在时间窗之前被删、
	// 之后再没出现过的攻击工具正是「清理完成」的形态，按时间窗裁会把最该看的那条裁掉。
	out = append(out, CollectTrashRecords()...)
	// USB 接入历史同样不传 days。它还多一层：这一维度必定带一条「采集范围」声明，
	// 说明 Linux 的内核日志会轮转、「查不到」不等于「没插过」。那条声明是 0 分的，
	// 放进上面的排序里必然垫底、必然被截掉——而它正是读懂这个维度所需的第一句话。
	out = append(out, CollectUSBHistoryLinux()...)

	if out == nil {
		return []model.EventLogItem{}
	}
	return out
}

// collectAuthLog 解析 SSH/sudo 认证日志：登录成功、登录失败（聚合判爆破）、sudo 提权、新建用户。
// days 控制回溯时间窗：仅统计最近 days 天内的事件（兼容 ISO8601 与传统 syslog 时间戳）。
func collectAuthLog(days int, observers ...rules.SigmaObserver) []model.EventLogItem {
	files := []string{
		"/var/log/auth.log", "/var/log/auth.log.1",
		"/var/log/secure", "/var/log/secure.1",
	}
	var callbacks []func(string, string, string)
	for _, observe := range observers {
		if observe != nil {
			callbacks = append(callbacks, func(line, ts, path string) { observeSigmaAuth(observe, line, ts, path) })
		}
	}
	return collectTextAuth(files, time.Now().AddDate(0, 0, -shared.NormDays(days)), shared.SourceFor(model.DimLogAudit, shared.PartSysLog), shared.VisitLinuxLines, callbacks...)
}

// collectBashHistory 扫描各用户 shell 历史，提取含高危特征（反弹 shell/编码执行/下载执行/挖矿）的命令。
func collectBashHistory() []model.EventLogItem {
	var out []model.EventLogItem
	for _, home := range shared.LinuxHomeDirs() {
		user := filepath.Base(home)
		for _, name := range []string{".bash_history", ".zsh_history", ".sh_history"} {
			cnt := 0
			for _, line := range shared.ReadLinuxLines(filepath.Join(home, name)) {
				t := strings.TrimSpace(line)
				if t == "" || strings.HasPrefix(t, "#") {
					continue
				}
				low := strings.ToLower(t)
				hit, ok := shared.MatchAny(low, shared.SuspiciousCmd)
				if !ok {
					if hit, ok = shared.MatchAny(low, shared.MinerNames); !ok {
						continue
					}
				}
				if cnt >= 20 {
					break
				}
				cnt++
				var r shared.RiskAccumulator
				r.Add(45, "历史命令含高危特征: "+strings.TrimSpace(hit))
				it := model.EventLogItem{Channel: "bash_history", Category: "可疑历史命令", Detail: "[" + user + "] " + shared.RedactCloudMetadataCommand(t)}
				it.RiskLevel, it.RiskScore, it.RiskReasons = r.Result()
				out = append(out, it)
			}
		}
	}
	return out
}
