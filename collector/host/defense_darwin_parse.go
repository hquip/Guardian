package host

import (
	"strings"

	"guardian/model"
)

// parseDarwinSIP 解析 `csrutil status` 输出，检测 macOS 系统完整性保护（SIP）是否被关闭或降级。
func parseDarwinSIP(out string) (model.PersistenceItem, bool) {
	low := strings.ToLower(strings.TrimSpace(out))
	if low == "" {
		return model.PersistenceItem{}, false
	}
	switch {
	case strings.Contains(low, "status: disabled"):
		return model.PersistenceItem{
			Category:    "防御绕过",
			Name:        "macOS SIP 已关闭",
			Command:     "csrutil status",
			Location:    strings.TrimSpace(out),
			RiskLevel:   model.RiskHigh,
			RiskScore:   80,
			RiskReasons: []string{"系统完整性保护（SIP）已关闭，攻击者可篡改系统二进制与内核扩展（T1562.001）"},
		}, true
	case strings.Contains(low, "custom configuration"):
		return model.PersistenceItem{
			Category:    "防御绕过",
			Name:        "macOS SIP 为自定义削弱配置",
			Command:     "csrutil status",
			Location:    strings.TrimSpace(out),
			RiskLevel:   model.RiskMedium,
			RiskScore:   50,
			RiskReasons: []string{"系统完整性保护（SIP）部分子项已放开，请核对是否授权配置（T1562.001）"},
		}, true
	}
	return model.PersistenceItem{}, false
}

// parseDarwinGatekeeper 解析 `spctl --status` 输出，检测 Gatekeeper 是否被关闭。
func parseDarwinGatekeeper(out string) (model.PersistenceItem, bool) {
	low := strings.ToLower(strings.TrimSpace(out))
	if strings.Contains(low, "assessments disabled") {
		return model.PersistenceItem{
			Category:    "防御绕过",
			Name:        "macOS Gatekeeper 已关闭",
			Command:     "spctl --status",
			Location:    strings.TrimSpace(out),
			RiskLevel:   model.RiskHigh,
			RiskScore:   70,
			RiskReasons: []string{"Gatekeeper 应用签名校验已禁用，未签名恶意载荷可直接运行（T1553.001/T1562.001）"},
		}, true
	}
	return model.PersistenceItem{}, false
}

// parseDarwinALFState 解析 `/Library/Preferences/com.apple.alf globalstate` 值：
// 0 = 关闭，1 = 开启，2 = 仅允许基础服务。
func parseDarwinALFState(out string) (model.PersistenceItem, bool) {
	val := strings.TrimSpace(out)
	if val == "0" {
		return model.PersistenceItem{
			Category:    "防御绕过",
			Name:        "macOS 应用防火墙已关闭",
			Command:     "defaults read /Library/Preferences/com.apple.alf globalstate",
			Location:    "globalstate = 0",
			RiskLevel:   model.RiskMedium,
			RiskScore:   45,
			RiskReasons: []string{"macOS 应用防火墙（ALF）处于关闭状态（T1562.004）"},
		}, true
	}
	return model.PersistenceItem{}, false
}

// parseDarwinFileVault 解析 `fdesetup status` 输出，检测全盘加密状态。
func parseDarwinFileVault(out string) (model.PersistenceItem, bool) {
	low := strings.ToLower(strings.TrimSpace(out))
	if strings.Contains(low, "filevault is off") {
		return model.PersistenceItem{
			Category:    "加固基线",
			Name:        "macOS FileVault 未开启",
			Command:     "fdesetup status",
			Location:    strings.TrimSpace(out),
			RiskLevel:   model.RiskLow,
			RiskScore:   20,
			RiskReasons: []string{"系统卷未启用 FileVault 全盘加密，物理丢失或离线取证风险较高"},
		}, true
	}
	return model.PersistenceItem{}, false
}
