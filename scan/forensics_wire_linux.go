//go:build linux

package scan

import (
	"guardian/collector/container"
	"guardian/collector/host"
	"guardian/collector/persistence"
	"guardian/collector/shared"
	"guardian/model"
)

// CollectForensicsPersist 汇总本批新增的 Linux 持久化/后门面取证项（SSH 后门、提权面、
// 计划任务/内核、无文件/登录劫持），统一并入「自启/持久化」维度。days 控制近期改动时间窗。
func CollectForensicsPersist(days int) forensicsPersistSnapshot {
	var out []model.PersistenceItem
	out = append(out, persistence.CollectSSHForensics(days)...)
	out = append(out, persistence.CollectSSHExtra(days)...)
	out = append(out, persistence.CollectPrivEsc()...)
	out = append(out, persistence.CollectSchedAndModules()...)
	out = append(out, host.CollectRootCertificates()...)
	out = append(out, persistence.CollectFilelessPersist()...)
	out = append(out, persistence.CollectPersistT1()...)
	out = append(out, host.CollectFirewallRules()...)
	out = append(out, container.CollectContainers()...)
	ebpf, inventory := host.CollectEbpf()
	out = append(out, ebpf...)
	out = append(out, host.CollectHiddenImmutable()...)
	out = append(out, host.CollectReverseShell()...)
	out = append(out, persistence.CollectT3()...)
	out = append(out, persistence.CollectBackdoorVariants()...)
	out = append(out, host.CollectHardening()...)
	out = append(out, host.CollectCredentialExposure()...) // 凭据明文残留（对标 Windows 侧同名采集）
	return forensicsPersistSnapshot{findings: out, ebpfInventory: inventory}
}

// forensicsCats 本批取证项使用的 Persistence category 集合（供「近 N 天」快速重扫时定位并刷新这些项）。
func forensicsCats() map[string]bool {
	return map[string]bool{
		"SSH配置审计": true, "SSH配置时间": true, "SSH授权时间": true, "SSH私钥": true,
		"SSH客户端后门": true, "SSH出站": true,
		"SSH授权审计": true, "SSH登录脚本": true, "SSHD程序": true, "SSH库劫持": true,
		"SUID": true, "SGID": true, "PAM后门": true, "PAM模块": true, "文件能力": true,
		"at任务": true, "systemd timer": true, host.RootCertCategory: true,
		"防火墙规则": true, "eBPF": true,
		"无文件进程(deleted)": true, "环境/登录劫持": true,
		container.Category: true, container.KubernetesCategory: true,
	}
}

// RefreshForensicsPersist 在「近 N 天」快速重扫时，仅替换持久化维度里与时间窗相关的本批取证项
// （如 SSH 配置改动时间随时间窗变化），其余持久化项沿用基线结果；返回重新排序后的列表。
func RefreshForensicsPersist(base []model.PersistenceItem, days int) []model.PersistenceItem {
	cats := forensicsCats()
	kept := make([]model.PersistenceItem, 0, len(base))
	for _, p := range base {
		if !cats[p.Category] {
			kept = append(kept, p)
		}
	}
	kept = append(kept, CollectForensicsPersist(days).findings...)
	return shared.SortPersistence(kept)
}
