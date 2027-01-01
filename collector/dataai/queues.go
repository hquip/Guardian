package dataai

import (
	"bytes"
	"net/url"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

var rabbitLegacyGuest = regexp.MustCompile(`(?i)\{\s*loopback_users\s*,\s*(?:\[\s*\]|none)\s*\}`)
var rabbitAuth = regexp.MustCompile(`(?i)(?:PLAIN|AMQPLAIN) login refused|HTTP access denied`)
var rabbitSignals = []signal{
	sig(`\bdeleting\s+(?:vhost|queue|exchange|user)\b`, "删除 RabbitMQ 资源", medium),
	sig(`\b(?:creating user[^\r\n]*\badministrator|setting user tags[^\r\n]*\badministrator)\b`, "管理员账号变更", medium),
}

func rabbitMQ(c *check, s service) {
	c.configs(s, func(path string, b []byte) {
		cfg := settings(b, "=")
		if is(cfg["loopback_users"], "none") || is(cfg["loopback_users.guest"], "false") || rabbitLegacyGuest.Match(stripCommentLines(b, '%')) {
			c.finding(path, "guest 允许远程登录", "配置取消默认 guest 用户的回环限制", high)
		}
	})
	for _, path := range c.paths(s.extras) {
		b, st, ok := c.read(path, configLimit, false)
		if runtime.GOOS != "windows" && st != nil && st.Mode().Perm()&0077 != 0 {
			c.finding(path, "Erlang cookie 权限过宽", "文件对组或其他用户开放", high)
		}
		if ok && weakCookie(string(b)) {
			c.finding(path, "Erlang cookie 过弱", "节点共享 cookie 过短、重复或使用常见弱值", high)
		}
	}
	c.logs(s.logs, rabbitSignals, rabbitAuth)
}

func stripCommentLines(b []byte, prefix byte) []byte {
	var out []byte
	for line := range bytes.SplitSeq(b, []byte{'\n'}) {
		if trimmed := bytes.TrimSpace(line); len(trimmed) > 0 && trimmed[0] != prefix {
			out = append(append(out, line...), '\n')
		}
	}
	return out
}

func weakCookie(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return len(s) < 16 || strings.Trim(s, s[:1]) == "" || strings.Contains(s, "rabbitmqcookie") ||
		strings.Contains(s, "changeme") || strings.Contains(s, "secretcookie")
}

var shellSetting = regexp.MustCompile(`(?i)[;|\x60]|\$\(|(?:^|\s)(?:sh\s+-c|bash\s+-i|curl\b|wget\b)`)
var rocketKey = regexp.MustCompile(`(?im)^[ \t]*(?:-[ \t]*)?(accessKey|secretKey)[ \t]*:[ \t]*([^\r\n]+)`)
var rocketSignals = []signal{
	sig(`\b(?:updateBrokerConfig|updateNamesrvConfig|UPDATE_BROKER_CONFIG)\b[^\r\n]*(?:rocketmqHome|filterServerNums|brokerConfigPath|\bcurl\b|\bwget\b|\bbash\b|\$\()`, "可疑服务配置更新", high),
	sig(`\b(?:updateBrokerConfig|updateNamesrvConfig|UPDATE_BROKER_CONFIG)\b`, "服务配置更新记录", medium),
	sig(`\b(?:deleteTopic|DELETE_TOPIC_IN_BROKER)\b`, "删除主题记录", medium),
}
var rocketAuth = regexp.MustCompile(`(?i)\bAclException\b`)

func rocketMQ(c *check, s service) {
	c.configs(s, func(path string, b []byte) {
		if filepath.Ext(path) == ".yml" || filepath.Ext(path) == ".yaml" {
			var user string
			for _, match := range rocketKey.FindAllSubmatch(b, -1) {
				value := setting(string(match[2]))
				if is(string(match[1]), "accessKey") {
					user = value
				} else if (user == "RocketMQ" || user == "rocketmq2") && value == "12345678" {
					c.finding(path, "默认 ACL 密钥", "ACL 账号仍采用示例密钥", high)
					break
				}
			}
			return
		}
		cfg := settings(b, "=:")
		if !is(cfg["aclenable"], "true") {
			c.finding(path, "Broker ACL 未启用", "Broker 配置未启用访问控制；请核实版本与管理面可达性", high)
		}
		for _, key := range []string{"rocketmqhome", "filterservernums", "brokerconfigpath"} {
			if shellSetting.MatchString(cfg[key]) {
				c.finding(path, "Broker 配置含命令迹象", "Broker 路径或过滤服务设置包含 shell 命令特征", high)
				break
			}
		}
	})
	c.logs(s.logs, rocketSignals, rocketAuth)
}

var kafkaOpen = regexp.MustCompile(`(?i)(?:^|,)\s*PLAINTEXT://(?:0\.0\.0\.0|\[::\])?:[0-9]+`)
var kafkaJNDI = regexp.MustCompile(`(?i)\bsasl\.jaas\.config\b[^\r\n]*(?:\bJndiLoginModule\b|(?:ldap|rmi)://)`)
var kafkaSignals = []signal{
	sig(kafkaJNDI.String(), "CVE-2023-25194 相关日志", high),
	sig(`\b(?:Deleting topic|TopicDeletionManager)\b`, "删除主题记录", medium),
}
var kafkaAuth = regexp.MustCompile(`(?i)\bSaslAuthenticationException\b|Authentication failed`)

func kafkaConnectClass(arg string) bool {
	return arg == "org.apache.kafka.connect.cli.ConnectDistributed" || arg == "org.apache.kafka.connect.cli.ConnectStandalone"
}

func kafkaConnectExposed(cfg map[string]string, running bool) bool {
	if listeners := cfg["listeners"]; listeners != "" {
		for listener := range strings.SplitSeq(listeners, ",") {
			u, err := url.Parse(strings.TrimSpace(listener))
			if err == nil && (is(u.Scheme, "http") || is(u.Scheme, "https")) && u.Host != "" &&
				!loopback(strings.TrimSuffix(u.Hostname(), ".")) {
				return true
			}
		}
		return false
	}
	if host := cfg["rest.host.name"]; host != "" {
		return !loopback(strings.TrimSuffix(host, "."))
	}
	return running
}

func kafka(c *check, s service) {
	c.configs(s, func(path string, b []byte) {
		cfg := settings(b, "=:")
		running := s.kafkaConnectConfigs[path]
		connect := running || strings.HasPrefix(filepath.Base(path), "connect-") || cfg["bootstrap.servers"] != "" && cfg["key.converter"] != ""
		if connect {
			if kafkaConnectExposed(cfg, running) && cfg["rest.extension.classes"] == "" {
				c.finding(path, "Connect REST 未配置认证扩展", "Connect REST 在非回环地址监听且未配置 REST 扩展", high)
			}
		} else {
			if kafkaOpen.MatchString(cfg["listeners"]) && cfg["authorizer.class.name"] == "" {
				c.finding(path, "Broker 明文开放监听", "Broker 的 PLAINTEXT 监听无认证且未配置授权器", high)
			}
			if is(cfg["allow.everyone.if.no.acl.found"], "true") {
				c.finding(path, "无 ACL 时放行", "Broker 配置允许访问未配置 ACL 的资源", high)
			}
		}
		if kafkaJNDI.Match(stripCommentLines(b, '#')) {
			c.finding(path, "JAAS 包含可疑 JNDI 配置", "JAAS 配置包含 JNDI 登录模块或远程目录协议", high)
		}
	})
	c.logs(s.logs, kafkaSignals, kafkaAuth)
}
