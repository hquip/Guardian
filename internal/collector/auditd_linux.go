//go:build linux

package collector

import "strings"

// CollectAuditLog 解析 auditd 日志(/var/log/audit/audit.log)的高危事件（execve 高危特征、认证失败），
// 并入「日志审计」维度。auditd 时间戳为 audit(epoch:id) 格式，按日志轮转控制范围、不做逐行天数过滤。
func CollectAuditLog(days int) []EventLogItem {
	lines := readLines("/var/log/audit/audit.log")
	if len(lines) == 0 {
		return nil
	}
	var out []EventLogItem
	cnt := 0
	for _, line := range lines {
		low := strings.ToLower(line)
		var r riskAccumulator
		cat := ""
		if strings.Contains(low, "type=execve") {
			if hit, ok := matchAny(low, suspiciousCmd); ok {
				r.add(40, "auditd execve 含高危特征: "+strings.TrimSpace(hit))
				cat = "可疑 execve"
			}
		}
		if cat == "" && strings.Contains(low, "res=failed") &&
			(strings.Contains(low, "type=user_auth") || strings.Contains(low, "type=user_login")) {
			r.add(20, "auditd 认证失败事件")
			cat = "认证失败"
		}
		if cat == "" {
			continue
		}
		if cnt >= 80 {
			break
		}
		cnt++
		it := EventLogItem{Channel: "auditd", Category: cat, Detail: cleanLine(line)}
		it.RiskLevel, it.RiskScore, it.RiskReasons = r.result()
		out = append(out, it)
	}
	return out
}
