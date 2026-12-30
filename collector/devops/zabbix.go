package devops

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"guardian/model"
)

func collectZabbix(src model.SourceScope, procs []devopsProcess) []model.PersistenceItem {
	d := devopsCheck{src: src, platform: "Zabbix"}
	configs := []string{"/etc/zabbix/zabbix_server.conf", "/etc/zabbix/zabbix_agentd.conf", "/etc/zabbix/zabbix_agent2.conf",
		"/etc/zabbix/zabbix_agentd.d/*.conf", "/etc/zabbix/zabbix_agent2.d/*.conf"}
	logs := []string{"/var/log/zabbix/*.log"}
	if runtime.GOOS == "windows" {
		roots := []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)")}
		configs = under(roots, "Zabbix Agent*/*.conf", "Zabbix Agent*/*.d/*.conf")
		logs = under(roots, "Zabbix Agent*/*.log")
	}
	for _, p := range procs {
		switch p.executable() {
		case "zabbix_server", "zabbix_agentd", "zabbix_agent2":
			configs = append(configs, p.path(p.arg("-c")), p.path(p.arg("--config")))
		}
	}
	d.zabbix(configs, logs)
	return d.items
}

func (d *devopsCheck) zabbix(configs, logs []string) {
	var scripts []string
	seen := make(map[string]bool)
	for pending := d.paths(configs...); len(pending) > 0; {
		path := pending[0]
		pending = pending[1:]
		if seen[path] {
			continue
		}
		if len(seen) == pathLimit {
			d.src.HitLimit(path, len(seen), "达到 Zabbix 配置读取上限")
			break
		}
		seen[path] = true
		content, mode, ok := d.read(path, configLimit, false)
		if !ok {
			continue
		}
		if filepath.Base(path) == "zabbix_server.conf" && runtime.GOOS != "windows" {
			scripts = append(scripts, "/usr/lib/zabbix/alertscripts", "/usr/lib/zabbix/externalscripts")
		}
		for line := range strings.SplitSeq(content, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			v = configValue(v)
			switch strings.TrimSpace(k) {
			case "EnableRemoteCommands":
				if v == "1" {
					d.finding(path, "代理允许远程命令", "EnableRemoteCommands 明确配置为 1", high)
				}
			case "AllowKey":
				if v == "system.run[*]" {
					d.finding(path, "代理允许任意 system.run", "AllowKey 放行任意 system.run 命令", high)
				}
			case "UserParameter":
				if _, command, ok := strings.Cut(v, ","); ok && suspiciousScript(command) {
					d.finding(path, "可疑 UserParameter", "Zabbix 自定义监控项包含可疑命令", high)
				}
			case "AllowRoot":
				if v == "1" {
					d.finding(path, "允许以 root 运行", "AllowRoot 明确配置为 1", medium)
				}
			case "Server":
				for _, server := range strings.Split(v, ",") {
					if server = strings.TrimSpace(server); server == "0.0.0.0/0" || server == "::/0" {
						d.finding(path, "接受任意来源连接", "代理 Server 允许任意来源地址", medium)
					}
				}
			case "DBPassword":
				if v != "" && d.worldReadable(path, mode) {
					d.finding(path, "数据库密码配置可被其他用户读取", "包含 DBPassword 的配置具有 Unix 其他用户读取权限", medium)
				}
			case "AlertScriptsPath", "ExternalScripts":
				if filepath.IsAbs(v) {
					scripts = append(scripts, v)
				}
			case "LogFile":
				if filepath.IsAbs(v) {
					logs = append(logs, v)
				}
			case "Include":
				if filepath.IsAbs(v) {
					pending = append(pending, d.zabbixIncludes(v)...)
				}
			}
		}
	}
	count := 0
	for _, root := range d.paths(scripts...) {
		d.walk(root, func(path string, entry os.DirEntry) bool {
			if entry.Type().IsRegular() && count < pathLimit {
				count++
				if content, _, ok := d.read(path, configLimit, false); ok && suspiciousScript(content) {
					d.finding(path, "可疑告警或外部脚本", "Zabbix 脚本目录包含可疑命令执行", high)
				}
			}
			return entry.IsDir()
		})
		if count == pathLimit {
			d.src.HitLimit(root, count, "达到 Zabbix 脚本读取上限")
			break
		}
	}
	d.logs(logs, d.zabbixLog)
}

func (d *devopsCheck) zabbixIncludes(pattern string) []string {
	wildcard := strings.ContainsAny(pattern, "*?[")
	var out []string
	for _, path := range d.paths(pattern) {
		resolved, ok := d.resolve(path)
		if !ok {
			continue
		}
		st, err := os.Stat(resolved)
		if err != nil {
			d.fileError(path, err)
			continue
		}
		if st.Mode().IsRegular() || (!wildcard && !st.IsDir()) {
			out = append(out, path)
		} else if st.IsDir() && !wildcard {
			for _, entry := range d.entries(path) {
				if entry.Type().IsRegular() {
					out = append(out, filepath.Join(path, entry.Name()))
				}
				if len(out) == pathLimit {
					break
				}
			}
		}
		if len(out) == pathLimit {
			d.src.HitLimit(pattern, len(out), "达到 Zabbix Include 配置路径上限")
			break
		}
	}
	return out
}

func (d *devopsCheck) zabbixLog(path, content string) {
	for line := range strings.SplitSeq(content, "\n") {
		lower := strings.ToLower(line)
		if strings.Contains(lower, "system.run[") && suspiciousScript(line) {
			d.finding(path, "可疑 system.run 命令", "日志记录 system.run 中的可疑命令", high)
		}
		if containsAny(lower, "index_sso.php", "saml") && containsAny(lower, "cve-2022-23131", "invalid session signature", "invalid session cookie", "invalid session data", "saml_data") {
			d.finding(path, "可疑 SAML 会话访问", "SAML 登录日志包含异常会话线索（CVE-2022-23131）", medium)
		}
	}
	if authBurst(content, func(line string) bool {
		return containsAny(line, "login failed", "authentication failed", "incorrect user name or password", "failed login")
	}) {
		d.finding(path, "登录失败集中出现", "短日志窗口内累计至少 10 次认证失败", medium)
	}
}
