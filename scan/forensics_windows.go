//go:build windows

package scan

import (
	"guardian/collector/host"
	"guardian/collector/persistence"
	"guardian/model"
)

// CollectForensicsPersist 汇总 Windows 新增的本地提权/加固面取证，并入「自启/持久化」维度。
func CollectForensicsPersist(days int) forensicsPersistSnapshot {
	var out []model.PersistenceItem
	out = append(out, persistence.CollectServicePrivEsc()...)
	out = append(out, host.CollectHardeningWin()...)
	out = append(out, persistence.CollectPersistBlindspotWin()...) // A 组：持久化盲区
	out = append(out, host.CollectCredentialExposure()...)         // C 组：凭据明文残留
	out = append(out, host.CollectNetAuditWin()...)                // D 组：网络面审计
	out = append(out, host.CollectIntegrityWin()...)               // E 组：系统完整性
	out = append(out, host.CollectHardeningExtraWin()...)          // F 组：加固审计扩展
	out = append(out, host.CollectNamedPipesWin()...)
	out = append(out, host.CollectUnsignedDLLsWin()...)
	out = append(out, persistence.CollectPersistExtendedWin()...)
	out = append(out, host.CollectRemoteAndTunnelWin()...)
	return forensicsPersistSnapshot{findings: out}
}

// RefreshForensicsPersist 「近 N 天」快速重扫时的刷新入口。Windows 侧这些取证项均为配置态、与日期窗
// 无关，直接复用基线结果，避免重复采集与条目翻倍。
func RefreshForensicsPersist(base []model.PersistenceItem, days int) []model.PersistenceItem {
	return base
}
