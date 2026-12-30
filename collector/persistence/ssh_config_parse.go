package persistence

import (
	"guardian/collector/shared"
	"guardian/model"
	"strings"
)

// AnalyzeSSHConfig scores the directives in a static sshd configuration file.
func AnalyzeSSHConfig(path string, lines []string) []model.PersistenceItem {
	var out []model.PersistenceItem
	for _, finding := range auditSSHConfigLines(path, lines) {
		out = append(out, finding.PersistenceItem)
	}
	return out
}

type sshFileFinding struct {
	model.PersistenceItem
	inMatch bool
}

func auditSSHConfigLines(path string, lines []string) []sshFileFinding {
	var out []sshFileFinding
	inMatch := false
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val := sshKV(line)
		if strings.EqualFold(key, "match") {
			inMatch = true
		}
		if r := sshConfigRisk(key, val); len(r.Reasons) > 0 {
			out = append(out, sshFileFinding{shared.ScoredPersistence("SSH配置审计", key, line, path, r), inMatch})
		}
	}
	return out
}

func sshConfigRisk(key, val string) shared.RiskAccumulator {
	var r shared.RiskAccumulator
	switch strings.ToLower(key) {
	case "permitrootlogin":
		switch strings.ToLower(val) {
		case "yes":
			r.Add(45, "PermitRootLogin yes：允许 root 直接 SSH 登录（爆破/后门高风险）")
		case "prohibit-password", "without-password":
			r.Add(15, "PermitRootLogin "+val+"：允许 root 免密(公钥)登录，核实授权公钥来源")
		}
	case "permitemptypasswords":
		if strings.EqualFold(val, "yes") {
			r.Add(70, "PermitEmptyPasswords yes：允许空口令登录（严重后门特征）")
		}
	case "passwordauthentication":
		if strings.EqualFold(val, "yes") {
			r.Add(10, "PasswordAuthentication yes：开放密码认证，易遭爆破")
		}
	case "authorizedkeysfile":
		if nonstandardSSHKeyFiles(val) {
			r.Add(45, "AuthorizedKeysFile 指向非标准路径："+val+"（万能公钥后门嫌疑）")
		}
	case "authorizedkeyscommand":
		if val != "" && !strings.EqualFold(val, "none") {
			r.Add(40, "AuthorizedKeysCommand 动态下发公钥："+val+"（核实是否后门脚本）")
		}
	case "forcecommand":
		if val != "" && !strings.EqualFold(val, "none") {
			r.Add(35, "ForceCommand 强制执行："+val+"（可能为后门/隧道命令）")
		}
	case "permittunnel":
		if val != "" && !strings.EqualFold(val, "no") {
			r.Add(25, "PermitTunnel "+val+"：允许 SSH 隧道（数据外带/横向）")
		}
	case "allowtcpforwarding":
		if strings.EqualFold(val, "yes") || strings.EqualFold(val, "all") {
			r.Add(15, "AllowTcpForwarding 开启：可端口转发(隧道/横向)")
		}
	case "gatewayports":
		if strings.EqualFold(val, "yes") || strings.EqualFold(val, "clientspecified") {
			r.Add(20, "GatewayPorts "+val+"：转发端口暴露到非本地（可被外部利用）")
		}
	case "usepam":
		if strings.EqualFold(val, "no") {
			r.Add(25, "UsePAM no：绕过 PAM 认证链（可能配合弱认证/PAM 后门）")
		}
	case "port":
		if val != "" && val != "22" {
			r.Add(10, "SSH 监听非标准端口 "+val+"（留意是否隐藏服务/改端口规避）")
		}
	case "allowusers", "allowgroups":
		r.Add(5, key+" "+val+"：登录白名单，核实是否含可疑/克隆账号")
	case "subsystem":
		if nonstandardSSHSubsystem(val) {
			r.Add(20, "Subsystem 非标准："+val+"（核实是否后门子系统）")
		}
	case "match":
		r.Add(10, "Match 条件块："+val+"（条件化配置，核实是否定向后门）")
	}
	return r
}
