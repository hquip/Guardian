//go:build linux

package persistence

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectSSHForensics 对 SSH 服务做应急取证（红队最爱改 sshd 留后门），结果并入「自启/持久化」维度：
//  1. sshd_config 危险配置审计：放开 root 登录 / 空口令 / 万能公钥 / ForceCommand / 隧道转发等
//  2. SSH 关键文件改动时间：sshd_config(.d) / host key / authorized_keys / ~/.ssh/config —— 植入后门必写这些文件，
//     mtime/ctime 是直接证据；ctime 难以用 touch 伪造，可揭穿时间回写
//  3. 各用户 ~/.ssh 私钥枚举（窃取/驻留私钥用于横向）
//  4. known_hosts 出站目标（该主机曾 SSH 连到哪些主机 = 横向移动出站痕迹）
//  5. ~/.ssh/config 的 ProxyCommand 后门（命令执行 / 隧道跳板）
//
// days 控制「近期改动」高亮阈值（用户在 Web 端可选 7/30/90 天）。
func CollectSSHForensics(days int) []model.PersistenceItem {
	days = shared.NormDays(days)
	static := auditSSHDConfig()
	effective := auditSSHEffective(static)
	var out []model.PersistenceItem
	for _, entry := range static {
		out = append(out, entry.PersistenceItem)
	}
	out = append(out, effective...)
	out = append(out, sshConfigFileTimes(days)...)
	out = append(out, sshUserArtifacts(days)...)
	return out
}

// auditSSHDConfig 审计 sshd_config 及其 .d 片段里的危险配置项。
func auditSSHDConfig() []sshFileFinding {
	files := []string{"/etc/ssh/sshd_config"}
	files = append(files, shared.GlobFiles("/etc/ssh/sshd_config.d")...)
	var out []sshFileFinding
	for _, path := range files {
		out = append(out, auditSSHConfigLines(path, shared.ReadLinuxLines(path))...)
	}
	return out
}

func auditSSHEffective(static []sshFileFinding) []model.PersistenceItem {
	const source = "sshd -T"
	src := shared.SourceFor(model.DimPersistence, "SSH生效配置")
	body, state, detail := shared.RunLinuxSnapshotCommand(5*time.Second, "sshd", "-T")
	settings := parseSSHDEffectiveConfig(body)
	if state == model.SourceRead && len(settings) == 0 {
		state, detail = model.SourceNotFound, "未返回 SSH 生效配置"
	}
	src.Record(source, state, len(settings), detail)
	return effectiveSSHFindings(settings, static)
}

func effectiveSSHFindings(settings []sshEffectiveSetting, static []sshFileFinding) []model.PersistenceItem {
	type settingKey struct{ key, value string }
	identity := func(key, value string) settingKey {
		key = strings.ToLower(key)
		switch key {
		case "permitrootlogin", "permitemptypasswords", "passwordauthentication", "permittunnel",
			"allowtcpforwarding", "gatewayports", "usepam":
			value = strings.ToLower(value)
		}
		return settingKey{key, value}
	}
	matches := make(map[settingKey][]int)
	for i, item := range static {
		if item.inMatch {
			continue
		}
		key, value := sshKV(item.Command)
		id := identity(key, value)
		matches[id] = append(matches[id], i)
	}
	var out []model.PersistenceItem
	seen := make(map[settingKey]bool)
	for _, setting := range settings {
		id := identity(setting.key, setting.value)
		if seen[id] {
			continue
		}
		seen[id] = true
		if indexes := matches[id]; len(indexes) > 0 {
			for _, i := range indexes {
				static[i].RiskReasons = append(static[i].RiskReasons, "sshd -T 确认该值为默认连接上下文的生效配置")
			}
			continue
		}
		out = append(out, shared.ScoredPersistence("SSH配置审计", setting.key, setting.key+" "+setting.value, "sshd -T", sshConfigRisk(setting.key, setting.value)))
	}
	return out
}

// sshConfigFileTimes 报告 SSH 关键文件的改动时间（红队改 sshd 做后门的直接时间证据）。
func sshConfigFileTimes(days int) []model.PersistenceItem {
	paths := []string{"/etc/ssh/sshd_config", "/etc/ssh/ssh_config"}
	paths = append(paths, shared.GlobFiles("/etc/ssh/sshd_config.d")...)
	paths = append(paths, shared.GlobFiles("/etc/ssh/ssh_config.d")...)
	for _, p := range shared.GlobFiles("/etc/ssh") {
		base := filepath.Base(p)
		if strings.HasPrefix(base, "ssh_host_") && !strings.HasSuffix(base, ".pub") {
			paths = append(paths, p)
		}
	}

	seen := map[string]bool{}
	var out []model.PersistenceItem
	for _, p := range paths {
		if seen[p] {
			continue
		}
		seen[p] = true
		mt, ct, ok := shared.FileTimes(p)
		if !ok {
			continue
		}
		var r shared.RiskAccumulator
		if shared.WithinDays(mt, days) {
			r.Add(35, "SSH 配置近 "+strconv.Itoa(days)+" 天被修改(mtime "+shared.FmtTime(mt)+")，核实是否后门植入")
		}
		if shared.WithinDays(ct, days) && mt.Unix() != ct.Unix() {
			r.Add(25, "inode 近期变更(ctime "+shared.FmtTime(ct)+")，与 mtime 不一致，疑似 touch 回写时间掩盖改动")
		}
		if len(r.Reasons) == 0 {
			r.Add(0, "SSH 配置文件（改动时间基线）")
		}
		out = append(out, shared.ScoredPersistence("SSH配置时间", filepath.Base(p), "mtime="+shared.FmtTime(mt)+"  ctime="+shared.FmtTime(ct), p, r))
	}
	return out
}

// sshUserArtifacts 逐用户排查 ~/.ssh：authorized_keys 改动时间、私钥、known_hosts 出站、client config 后门。
func sshUserArtifacts(days int) []model.PersistenceItem {
	privKeyNames := []string{"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "identity"}
	var out []model.PersistenceItem
	for _, home := range shared.LinuxHomeDirs() {
		sshDir := filepath.Join(home, ".ssh")
		user := filepath.Base(home)

		for _, ak := range []string{"authorized_keys", "authorized_keys2"} {
			p := filepath.Join(sshDir, ak)
			mt, ct, ok := shared.FileTimes(p)
			if !ok {
				continue
			}
			var r shared.RiskAccumulator
			if shared.WithinDays(mt, days) {
				r.Add(40, "["+user+"] authorized_keys 近 "+strconv.Itoa(days)+" 天被修改(mtime "+shared.FmtTime(mt)+")，疑似植入后门公钥")
			} else {
				r.Add(5, "["+user+"] authorized_keys 存在(mtime "+shared.FmtTime(mt)+")")
			}
			out = append(out, shared.ScoredPersistence("SSH授权时间", user, "mtime="+shared.FmtTime(mt)+"  ctime="+shared.FmtTime(ct), p, r))
		}

		for _, kn := range privKeyNames {
			p := filepath.Join(sshDir, kn)
			if _, err := os.Stat(p); err == nil {
				var r shared.RiskAccumulator
				r.Add(20, "["+user+"] 存在 SSH 私钥 "+kn+"（泄露后可横向，核实是否应存在）")
				out = append(out, shared.ScoredPersistence("SSH私钥", user, p, p, r))
			}
		}

		for _, raw := range shared.ReadLinuxLines(filepath.Join(sshDir, "config")) {
			line := strings.TrimSpace(raw)
			if strings.HasPrefix(strings.ToLower(line), "proxycommand") {
				var r shared.RiskAccumulator
				r.Add(35, "["+user+"] ~/.ssh/config ProxyCommand 后门嫌疑："+line)
				out = append(out, shared.ScoredPersistence("SSH客户端后门", user, line, filepath.Join(sshDir, "config"), r))
			}
		}

		khCount := 0
		for _, raw := range shared.ReadLinuxLines(filepath.Join(sshDir, "known_hosts")) {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			khCount++
		}
		if khCount > 0 {
			var r shared.RiskAccumulator
			r.Add(5, "["+user+"] known_hosts 记录 "+strconv.Itoa(khCount)+" 个曾连接的 SSH 目标（出站横向线索）")
			out = append(out, shared.ScoredPersistence("SSH出站", user, strconv.Itoa(khCount)+" 个已知主机", filepath.Join(sshDir, "known_hosts"), r))
		}
	}
	return out
}
