package devops

import (
	"path/filepath"
	"strings"

	"guardian/model"
)

func collectNacos(src model.SourceScope, procs []devopsProcess) []model.PersistenceItem {
	d := devopsCheck{src: src, platform: "Nacos"}
	homes := []string{"/opt/nacos", "/usr/local/nacos", "/data/nacos", "/home/*/nacos"}
	for _, p := range procs {
		jar := p.javaPackage("nacos-server")
		if p.executable() != "java" || (jar == "" && p.arg("-Dnacos.home") == "") {
			continue
		}
		homes = append(homes, p.path(p.arg("-Dnacos.home")), p.cwd)
		if path := p.path(jar); path != "" {
			homes = append(homes, filepath.Dir(path), filepath.Dir(filepath.Dir(path)))
		}
	}
	d.nacos(homes, []string{"/var/log/nacos/access_log*.log", "/var/log/nacos/nacos.log", "/var/log/nacos/config-server.log"})
	return d.items
}

func (d *devopsCheck) nacos(homes, logs []string) {
	for _, path := range d.paths(under(homes, "conf/application.properties")...) {
		content, _, ok := d.read(path, configLimit, false)
		if !ok {
			continue
		}
		cfg := properties(content)
		if strings.EqualFold(cfg["nacos.core.auth.enabled"], "false") {
			d.finding(path, "关闭鉴权", "Nacos 配置关闭服务鉴权；官方发行包默认如此，需结合网络访问范围核查", medium)
		}
		for _, key := range []string{"nacos.core.auth.plugin.nacos.token.secret.key", "nacos.core.auth.default.token.secret.key"} {
			switch cfg[key] {
			case "SecretKey012345678901234567890123456789012345678901234567890123456789",
				"VGhpc0lzTXlDdXN0b21TZWNyZXRLZXkwMTIzNDU2Nzg=":
				d.finding(path, "已知默认 JWT 密钥", "使用已知的 Nacos 默认令牌签名密钥", high)
			}
		}
		if cfg["nacos.core.auth.server.identity.key"] == "serverIdentity" && cfg["nacos.core.auth.server.identity.value"] == "security" {
			d.finding(path, "已知默认服务端身份", "使用已知的 Nacos 服务端身份键值对", high)
		}
		if strings.EqualFold(cfg["nacos.core.auth.enable.userAgentAuthWhite"], "true") {
			d.finding(path, "启用 User-Agent 鉴权白名单", "允许依据 User-Agent 跳过认证", high)
		}
	}
	d.logs(append(logs, under(homes, "logs/access_log*.log", "logs/nacos.log", "logs/config-server.log")...), d.nacosLog)
}

func (d *devopsCheck) nacosLog(path, content string) {
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.ToLower(line)
		if strings.Contains(line, "nacos-server") && containsAny(line, "/nacos/v1/auth/users", "/nacos/v1/cs/configs") {
			d.finding(path, "可疑 User-Agent 鉴权绕过", "敏感 API 日志中出现 Nacos-Server User-Agent", high)
		}
		if strings.Contains(line, "/nacos/v1/cs/ops/derby") {
			d.finding(path, "Derby SQL API 访问", "日志记录了敏感 Derby SQL API 的访问，需确认来源与响应", medium)
			if containsAny(line, "select", "union", "query=", "sql=", "%27") {
				d.finding(path, "可疑 Derby SQL API 请求", "Derby SQL API 日志同时包含 SQL 查询线索", high)
			}
		}
		if strings.Contains(line, "/nacos/v1/ns/raft") {
			d.finding(path, "Raft API 访问", "日志记录了敏感 Raft API 的访问，需确认来源与响应", medium)
			if containsAny(line, "hessian", "deserialize", "deserializ") {
				d.finding(path, "可疑 Raft 反序列化", "Raft API 日志同时包含 Hessian 或反序列化线索", high)
			}
		}
		if strings.Contains(line, "/nacos/v1/auth/users") && containsAny(line, "post ", `"method":"post"`, `"method": "post"`) {
			d.finding(path, "用户创建请求", "日志记录了创建 Nacos 用户的请求，需核对鉴权、响应与操作者", medium)
		}
	}
}
