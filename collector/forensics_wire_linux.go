//go:build linux

package collector

import (
	"guardian/collector/container"
)

// CollectForensicsPersist 汇总本批新增的 Linux 持久化/后门面取证项（SSH 后门、提权面、
// 计划任务/内核、无文件/登录劫持），统一并入「自启/持久化」维度。days 控制近期改动时间窗。
func CollectForensicsPersist(days int) forensicsPersistSnapshot {
	var out []PersistenceItem
	out = append(out, CollectSSHForensics(days)...)
	out = append(out, CollectSSHExtra(days)...)
	out = append(out, CollectPrivEsc()...)
	out = append(out, CollectSchedAndModules()...)
	out = append(out, collectRootCertificates()...)
	out = append(out, CollectFilelessPersist()...)
	out = append(out, CollectPersistT1()...)
	out = append(out, CollectFirewallRules()...)
	out = append(out, container.CollectContainers()...)
	ebpf, inventory := collectEbpf()
	out = append(out, ebpf...)
	out = append(out, CollectHiddenImmutable()...)
	out = append(out, CollectReverseShell()...)
	out = append(out, CollectT3()...)
	out = append(out, CollectBackdoorVariants()...)
	out = append(out, CollectHardening()...)
	out = append(out, CollectCredentialExposure()...) // 凭据明文残留（对标 Windows 侧同名采集）
	return forensicsPersistSnapshot{findings: out, ebpfInventory: inventory}
}

// forensicsCats 本批取证项使用的 Persistence category 集合（供「近 N 天」快速重扫时定位并刷新这些项）。
func forensicsCats() map[string]bool {
	return map[string]bool{
		"SSH配置审计": true, "SSH配置时间": true, "SSH授权时间": true, "SSH私钥": true,
		"SSH客户端后门": true, "SSH出站": true,
		"SSH授权审计": true, "SSH登录脚本": true, "SSHD程序": true, "SSH库劫持": true,
		"SUID": true, "SGID": true, "PAM后门": true, "PAM模块": true, "文件能力": true,
		"at任务": true, "systemd timer": true, rootCertCategory: true,
		"防火墙规则": true, "eBPF": true,
		"无文件进程(deleted)": true, "环境/登录劫持": true,
		container.Category: true, container.KubernetesCategory: true,
	}
}

// RefreshForensicsPersist 在「近 N 天」快速重扫时，仅替换持久化维度里与时间窗相关的本批取证项
// （如 SSH 配置改动时间随时间窗变化），其余持久化项沿用基线结果；返回重新排序后的列表。
func RefreshForensicsPersist(base []PersistenceItem, days int) []PersistenceItem {
	cats := forensicsCats()
	kept := make([]PersistenceItem, 0, len(base))
	for _, p := range base {
		if !cats[p.Category] {
			kept = append(kept, p)
		}
	}
	kept = append(kept, CollectForensicsPersist(days).findings...)
	return sortPersistence(kept)
}
