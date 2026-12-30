package devops

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"guardian/model"

	"go.yaml.in/yaml/v3"
)

func collectGrafana(src model.SourceScope, procs []devopsProcess) []model.PersistenceItem {
	d := devopsCheck{src: src, platform: "Grafana"}
	configs := []string{"/etc/grafana/grafana.ini", "/etc/grafana/custom.ini"}
	logs := []string{"/var/log/grafana/grafana.log"}
	provisioning := []string{"/etc/grafana/provisioning"}
	if runtime.GOOS == "windows" {
		homes := []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramData")}
		configs = under(homes, "GrafanaLabs/grafana/conf/custom.ini", "GrafanaLabs/grafana/conf/grafana.ini")
		logs = under(homes, "GrafanaLabs/grafana/data/log/grafana.log")
		provisioning = under(homes, "GrafanaLabs/grafana/conf/provisioning")
	}
	for _, p := range procs {
		if p.executable() != "grafana" && p.executable() != "grafana-server" {
			continue
		}
		configs = append(configs, p.path(p.arg("--config")))
		home := p.path(p.arg("--homepath"))
		if home == "" {
			home = p.cwd
		}
		configs = append(configs, under([]string{home}, "conf/custom.ini")...)
		logs = append(logs, under([]string{home}, "data/log/grafana.log")...)
		provisioning = append(provisioning, under([]string{home}, "conf/provisioning")...)
	}
	d.grafana(configs, logs, provisioning)
	return d.items
}

func iniSettings(content string) map[string]map[string]string {
	values := make(map[string]map[string]string)
	section := ""
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.ContainsRune(";#", rune(line[0])) {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if name, _, ok := strings.Cut(line[1:], "]"); ok {
				section = strings.ToLower(strings.TrimSpace(name))
			}
			continue
		}
		if key, value, ok := strings.Cut(line, "="); ok {
			if values[section] == nil {
				values[section] = make(map[string]string)
			}
			values[section][strings.ToLower(strings.TrimSpace(key))] = configValue(value)
		}
	}
	return values
}

func (d *devopsCheck) grafana(configs, logs, provisioning []string) {
	for _, path := range d.paths(configs...) {
		content, mode, ok := d.read(path, configLimit, false)
		if !ok {
			continue
		}
		cfg := iniSettings(content)
		anonymous, security := cfg["auth.anonymous"], cfg["security"]
		if strings.EqualFold(anonymous["enabled"], "true") {
			score := medium
			if role := strings.ToLower(anonymous["org_role"]); role == "admin" || role == "editor" {
				score = high
			}
			d.finding(path, "允许匿名访问", "Grafana 配置允许匿名访问组织", score)
		}
		if strings.EqualFold(cfg["users"]["allow_sign_up"], "true") {
			d.finding(path, "开放用户注册", "Grafana 允许自行注册", medium)
		}
		if security["admin_password"] == "admin" {
			d.finding(path, "配置默认管理员密码", "配置明确指定官方默认初始密码；不代表当前数据库中的密码", high)
		}
		if strings.EqualFold(security["disable_brute_force_login_protection"], "true") {
			d.finding(path, "关闭登录爆破保护", "配置明确关闭登录爆破保护", medium)
		}
		if strings.TrimSpace(cfg["plugins"]["allow_loading_unsigned_plugins"]) != "" {
			d.finding(path, "允许加载未签名插件", "Grafana 配置显式允许指定的未签名插件", high)
		}
		if strings.EqualFold(cfg["unified_alerting"]["enabled"], "false") ||
			(strings.EqualFold(cfg["alerting"]["enabled"], "false") && !strings.EqualFold(cfg["unified_alerting"]["enabled"], "true")) {
			d.finding(path, "告警功能关闭", "配置显式关闭告警功能，需核对是否预期", medium)
		}
		if (literalSecret(security["secret_key"]) || literalSecret(security["admin_password"])) && d.worldReadable(path, mode) {
			d.finding(path, "明文凭据配置可被其他用户读取", "Grafana 安全配置具有 Unix 其他用户读取权限", medium)
		}
		if dir := cfg["paths"]["logs"]; filepath.IsAbs(dir) {
			logs = append(logs, filepath.Join(dir, "grafana.log"))
		}
		if dir := cfg["paths"]["provisioning"]; filepath.IsAbs(dir) {
			provisioning = append(provisioning, dir)
		}
	}
	for _, path := range d.paths(under(provisioning, "datasources/*.yaml", "datasources/*.yml")...) {
		d.grafanaDatasource(path)
	}
	d.logs(logs, d.grafanaLog)
}

func literalSecret(value string) bool {
	return value != "" && !strings.HasPrefix(value, "$")
}

func (d *devopsCheck) grafanaDatasource(path string) {
	content, mode, ok := d.read(path, configLimit, false)
	if !ok || !d.worldReadable(path, mode) {
		return
	}
	var cfg struct {
		Datasources []struct {
			Password          string
			BasicAuthPassword string         `yaml:"basicAuthPassword"`
			SecureJSONData    map[string]any `yaml:"secureJsonData"`
		}
	}
	if err := yaml.Unmarshal([]byte(content), &cfg); err != nil {
		d.src.Unavailable(path, "无法解析 Grafana 数据源 YAML")
		return
	}
	for _, datasource := range cfg.Datasources {
		if literalSecret(datasource.Password) || literalSecret(datasource.BasicAuthPassword) {
			d.finding(path, "数据源凭据可被其他用户读取", "数据源配置以明文保存凭据且具有 Unix 其他用户读取权限", medium)
		}
		for key, value := range datasource.SecureJSONData {
			key = strings.ToLower(key)
			if v, ok := value.(string); ok && literalSecret(v) && containsAny(key, "password", "token", "secret", "key", "authorization", "httpheadervalue") {
				d.finding(path, "数据源凭据可被其他用户读取", "数据源配置以明文保存凭据且具有 Unix 其他用户读取权限", medium)
			}
		}
	}
}

var grafanaFailedRequest = regexp.MustCompile(`\bstatus=(?:4|5)[0-9]{2}\b`)

func (d *devopsCheck) grafanaLog(path, content string) {
	for line := range strings.SplitSeq(content, "\n") {
		lower := strings.ToLower(line)
		if strings.Contains(lower, "/public/plugins/") && containsAny(lower, "../", "..%2f", "%2e%2e", "..%252f", "..\\") {
			d.finding(path, "可疑插件路径遍历", "插件资源请求包含目录遍历线索（CVE-2021-43798）", high)
		}
		if containsAny(lower, "alert rule deleted", "silence created", "silence updated", "mute timing created", "mute timing updated") ||
			(containsAny(lower, "/silences", "/silence/", "/mute_timings", "/mute-timings") &&
				containsAny(lower, "method=post", "method=put", "method=delete", "post /", "put /", "delete /") && !grafanaFailedRequest.MatchString(lower)) {
			d.finding(path, "告警静默或规则变更", "日志记录告警规则删除、静默或静默时段变更，需核对操作者", medium)
		}
	}
	if authBurst(content, func(line string) bool {
		return containsAny(line, "invalid username or password", "invalid username and password", "failed login attempt")
	}) {
		d.finding(path, "登录失败集中出现", "短日志窗口内累计至少 10 次认证失败", medium)
	}
}
