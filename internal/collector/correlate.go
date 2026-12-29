package collector

import "strings"

// CollectCorrelations 内置检测规则引擎（Sigma 式多条件关联）：跨「日志/登录会话/持久化/进程」维度
// 关联已采集痕迹，产出高置信度的攻击研判结论（区别于单点告警，直接给出"是否被入侵"的判断）。
func CollectCorrelations(r *ScanResult) []EventLogItem {
	var out []EventLogItem
	brute, newUser := false, false
	bruteSrc := ""
	var pubSuccess []string
	for _, e := range r.EventLogs {
		switch {
		case e.Channel == "btmp":
			brute = true
			if bruteSrc == "" {
				bruteSrc = corrFirstField(e.Detail)
			}
		case e.Channel == "wtmp" && e.Category == "登录成功会话" && strings.Contains(strings.Join(e.RiskReasons, ""), "公网"):
			pubSuccess = append(pubSuccess, e.Detail)
		}
		if e.Category == "新建用户" {
			newUser = true
		}
	}

	add := func(score int, cat, detail, reason string) {
		var rr riskAccumulator
		rr.add(score, reason)
		it := EventLogItem{Channel: "correlation", Category: cat, Detail: detail}
		it.RiskLevel, it.RiskScore, it.RiskReasons = rr.result()
		out = append(out, it)
	}

	if brute && len(pubSuccess) > 0 {
		add(80, "研判:疑似爆破成功入侵",
			"成功登录样本: "+strings.Join(corrFirstN(pubSuccess, 3), "; "),
			"检出 SSH 暴力破解且存在公网 IP 成功登录，疑似爆破成功——重点核实这些成功登录是否本人")
	}
	if brute && newUser {
		add(75, "研判:疑似后门账号", "爆破来源 "+bruteSrc,
			"暴力破解期间出现新建用户，疑似攻击者建立后门账号")
	}
	for _, p := range r.Persistence {
		if p.Category == "反弹shell" {
			add(85, "研判:活动反弹shell", p.Name+" "+p.Command,
				"检出活动反弹 shell 进程，主机大概率已被控——建议立即隔离取证")
		}
		if p.Category == "无文件进程(deleted)" {
			add(60, "研判:无文件驻留进程", p.Name+" "+p.Command,
				"存在可执行已删除仍在运行的进程，典型无文件后门，建议 dump 内存留证")
		}
	}
	return out
}

func corrFirstField(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return ""
}

func corrFirstN(ss []string, n int) []string {
	if len(ss) > n {
		return ss[:n]
	}
	return ss
}
