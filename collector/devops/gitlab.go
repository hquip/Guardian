package devops

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"guardian/model"

	"github.com/BurntSushi/toml"
)

func collectGitLab(src model.SourceScope, procs []devopsProcess) []model.PersistenceItem {
	d := devopsCheck{src: src, platform: "GitLab"}
	runners := under([]string{os.Getenv("HOME"), os.Getenv("USERPROFILE")}, ".gitlab-runner/config.toml")
	if runtime.GOOS == "windows" {
		runners = append(runners, under([]string{os.Getenv("SystemDrive"), os.Getenv("ProgramData")}, "GitLab-Runner/config.toml")...)
	} else {
		runners = append(runners, "/etc/gitlab-runner/config.toml")
	}
	for _, p := range procs {
		if p.executable() == "gitlab-runner" {
			runners = append(runners, p.path(p.arg("--config")), p.path(p.arg("-c")))
		}
	}
	for _, path := range d.paths(runners...) {
		d.gitlabRunner(path)
	}
	if runtime.GOOS != "windows" {
		d.gitlabServer("/etc/gitlab/gitlab.rb", "/var/opt/gitlab/git-data/repositories", "/opt/gitlab/embedded/service/gitlab-shell/hooks", []string{
			"/var/log/gitlab/gitlab-rails/production_json.log", "/var/log/gitlab/gitlab-rails/audit_json.log", "/var/log/gitlab/gitlab-rails/api_json.log",
			"/var/log/gitlab/gitlab-rails/auth_json.log", "/var/log/gitlab/nginx/gitlab_access.log",
		})
	}
	return d.items
}

type runnerConfig struct {
	Executor  string
	Token     string
	PreClone  string `toml:"pre_clone_script"`
	PreSource string `toml:"pre_get_sources_script"`
	PreBuild  string `toml:"pre_build_script"`
	PostBuild string `toml:"post_build_script"`
	Docker    struct {
		Privileged bool
		Volumes    []string
	}
}

var runnerHostMount = regexp.MustCompile(`(?i)^(?:/|/var/run/docker\.sock|/run/docker\.sock):|^(?:[a-z]:[\\/]):|^//\./pipe/docker_engine:`)

func (d *devopsCheck) gitlabRunner(path string) {
	content, mode, ok := d.read(path, configLimit, false)
	if !ok {
		return
	}
	var cfg struct{ Runners []runnerConfig }
	if _, err := toml.Decode(content, &cfg); err != nil {
		d.src.Unavailable(path, "无法解析 GitLab Runner TOML 配置")
		return
	}
	for _, r := range cfg.Runners {
		if strings.HasPrefix(r.Executor, "docker") {
			if r.Docker.Privileged {
				d.finding(path, "Docker Runner 使用特权容器", "Docker 执行器明确开启 privileged", high)
			}
			for _, mount := range r.Docker.Volumes {
				if runnerHostMount.MatchString(strings.TrimSpace(mount)) {
					d.finding(path, "Docker Runner 挂载敏感主机路径", "Docker 执行器挂载了主机根目录或容器引擎套接字", high)
				}
			}
		}
		for _, script := range []string{r.PreClone, r.PreSource, r.PreBuild, r.PostBuild} {
			if suspiciousScript(script) {
				d.finding(path, "Runner 可疑构建钩子", "Runner 源码或构建钩子包含可疑命令", high)
			}
		}
		if r.Token != "" && d.worldReadable(path, mode) {
			d.finding(path, "Runner Token 文件可被其他用户读取", "含 Runner Token 的 TOML 具有 Unix 其他用户读取权限", medium)
		}
	}
}

var gitlabHooksDir = regexp.MustCompile(`(?m)^\s*(?:gitaly|gitlab_shell)\[['"]custom_hooks_dir['"]\]\s*=\s*['"]([^'"\r\n]+)['"]`)
var gitlabGitalyHooksDir = regexp.MustCompile(`(?m)^\s*custom_hooks_dir:\s*['"]([^'"\r\n]+)['"]`)

func (d *devopsCheck) gitlabServer(config, repos, hooks string, logs []string) {
	hookRoots := []string{hooks}
	if content, _, ok := d.read(config, configLimit, false); ok {
		for _, re := range []*regexp.Regexp{gitlabHooksDir, gitlabGitalyHooksDir} {
			for _, match := range re.FindAllStringSubmatch(content, pathLimit) {
				if filepath.IsAbs(match[1]) {
					hookRoots = append(hookRoots, match[1])
				}
			}
		}
	}
	count := 0
	inspect := func(path string, entry os.DirEntry) bool {
		if entry.IsDir() {
			return strings.HasSuffix(entry.Name(), ".d")
		}
		if entry.Type().IsRegular() && !strings.HasSuffix(entry.Name(), ".sample") {
			if count == pathLimit {
				d.src.HitLimit(repos, count, "达到 GitLab 钩子读取上限")
				return false
			}
			count++
			if content, _, ok := d.read(path, configLimit, false); ok && suspiciousScript(content) {
				d.finding(path, "可疑 Git 钩子", "Git 钩子包含可疑命令执行或凭据访问", high)
			}
		}
		return false
	}
	for _, root := range d.paths(hookRoots...) {
		d.walk(root, inspect)
	}
	d.walk(repos, func(path string, entry os.DirEntry) bool {
		if !entry.IsDir() {
			return false
		}
		if entry.Name() == "hooks" || entry.Name() == "custom_hooks" {
			d.walk(path, inspect)
			return false
		}
		return !strings.HasSuffix(filepath.Base(filepath.Dir(path)), ".git")
	})
	d.logs(logs, d.gitlabLog)
}

func (d *devopsCheck) gitlabLog(path, content string) {
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.ToLower(line)
		switch {
		case strings.Contains(line, "/uploads/user") && containsAny(line, "djvu", "exiftool"):
			d.finding(path, "可疑上传处理", "上传日志同时包含 /uploads/user 和 DjVu/ExifTool（CVE-2021-22205 线索）", high)
		case gitlabPasswordReset(line):
			d.finding(path, "可疑密码重置", "密码重置记录包含多邮箱参数（CVE-2023-7028 线索）", high)
		case containsAny(line, "user_admin_status_updated", "admin granted", "granted admin", "impersonation started", "impersonation_start", "impersonation_token_created"):
			d.finding(path, "管理员权限或模拟身份变更", "审计日志记录管理员权限或模拟身份操作，需核对授权", medium)
		case containsAny(line, "personal_access_token_created", "personal access token created", "project_hook_created", "webhook created", "webhook updated", "project_hook_updated"):
			score := medium
			if payload.MatchString(line) || containsAny(line, "169.254.169.254", "127.0.0.1", "localhost") {
				score = high
			}
			d.finding(path, "Webhook 或访问令牌变更", "审计日志记录 Webhook 或访问令牌变更，需核对授权与目的地址", score)
		}
	}
	if authBurst(content, func(line string) bool {
		return containsAny(line, "failed login", "authentication failed", "failed to authenticate", "invalid login", "user_failed_login")
	}) {
		d.finding(path, "登录失败集中出现", "短日志窗口内累计至少 10 次认证失败", medium)
	}
}

func gitlabPasswordReset(line string) bool {
	if !containsAny(line, "/users/password", "password reset", "password_reset") {
		return false
	}
	if containsAny(line, "multiple email", "email[]", "email%5b%5d", "email_address[]") {
		return true
	}
	type auditDetails struct {
		Message string          `json:"custom_message"`
		Target  json.RawMessage `json:"target_details"`
	}
	var event struct {
		Params []struct {
			Key   string
			Value json.RawMessage
		}
		Email   json.RawMessage
		Detail  auditDetails
		Details auditDetails
	}
	if json.Unmarshal([]byte(line), &event) != nil {
		return false
	}
	for _, audit := range []auditDetails{event.Detail, event.Details} {
		if audit.Message != "ask for password reset" {
			continue
		}
		var encoded string
		if gitlabMultipleEmails(audit.Target) ||
			(json.Unmarshal(audit.Target, &encoded) == nil && gitlabMultipleEmails([]byte(encoded))) {
			return true
		}
	}
	if !strings.Contains(line, "/users/password") {
		return false
	}
	for _, param := range event.Params {
		var fields struct{ Email json.RawMessage }
		if param.Key == "user" && json.Unmarshal(param.Value, &fields) == nil && gitlabMultipleEmails(fields.Email) {
			return true
		}
	}
	return gitlabMultipleEmails(event.Email)
}

func gitlabMultipleEmails(raw []byte) bool {
	var emails []string
	return json.Unmarshal(raw, &emails) == nil && len(emails) > 1
}
