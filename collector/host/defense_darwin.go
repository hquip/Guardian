//go:build darwin

package host

import (
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectDefenseEvasion 检查 macOS 原生安全防护状态：SIP、Gatekeeper、应用防火墙（ALF）与 FileVault。
func CollectDefenseEvasion() []model.PersistenceItem {
	src := shared.SourceFor(model.DimPersistence, "防御绕过检查")
	var out []model.PersistenceItem

	if sipOut, err := runDarwinCmd(5*time.Second, "csrutil", "status"); err != nil && strings.TrimSpace(sipOut) == "" {
		src.Unavailable("csrutil status", "无法查询 SIP 状态: "+err.Error())
	} else {
		src.Read("csrutil status", 1, "")
		if it, ok := parseDarwinSIP(sipOut); ok {
			out = append(out, it)
		}
	}

	// spctl --status 在 assessments disabled 时退出码为 1，但 stdout/stderr 含明确状态文本。
	if spOut, err := runDarwinCmd(5*time.Second, "spctl", "--status"); err != nil && strings.TrimSpace(spOut) == "" {
		src.Unavailable("spctl --status", "无法查询 Gatekeeper 状态: "+err.Error())
	} else {
		src.Read("spctl --status", 1, "")
		if it, ok := parseDarwinGatekeeper(spOut); ok {
			out = append(out, it)
		}
	}

	if alfOut, err := runDarwinCmd(5*time.Second, "defaults", "read", "/Library/Preferences/com.apple.alf", "globalstate"); err != nil {
		src.Unavailable("com.apple.alf globalstate", "无法读取应用防火墙状态: "+err.Error())
	} else {
		src.Read("com.apple.alf globalstate", 1, "")
		if it, ok := parseDarwinALFState(alfOut); ok {
			out = append(out, it)
		}
	}

	if fvOut, err := runDarwinCmd(5*time.Second, "fdesetup", "status"); err != nil && strings.TrimSpace(fvOut) == "" {
		src.Unavailable("fdesetup status", "无法查询 FileVault 状态: "+err.Error())
	} else {
		src.Read("fdesetup status", 1, "")
		if it, ok := parseDarwinFileVault(fvOut); ok {
			out = append(out, it)
		}
	}

	return out
}
