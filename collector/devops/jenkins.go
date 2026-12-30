package devops

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"guardian/model"
)

func collectJenkins(src model.SourceScope, procs []devopsProcess) []model.PersistenceItem {
	d := devopsCheck{src: src, platform: "Jenkins"}
	homes := []string{os.Getenv("JENKINS_HOME")}
	if runtime.GOOS == "windows" {
		homes = append(homes, under([]string{os.Getenv("ProgramData"), os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)")}, "Jenkins", "Jenkins/.jenkins")...)
	} else {
		homes = append(homes, "/var/lib/jenkins", "/var/jenkins_home", "/opt/jenkins", "/usr/local/jenkins")
	}
	for _, p := range procs {
		if p.executable() != "java" {
			continue
		}
		if path := p.path(p.arg("-DJENKINS_HOME")); path != "" {
			homes = append(homes, path)
		}
		if war := p.javaPackage("jenkins.war"); war != "" {
			homes = append(homes, p.cwd)
			if userHome, err := os.UserHomeDir(); err == nil {
				homes = append(homes, filepath.Join(userHome, ".jenkins"))
			}
			if path := p.path(war); path != "" {
				homes = append(homes, filepath.Dir(path))
			}
		}
	}
	d.jenkins(homes, []string{"/var/log/jenkins/*.log"})
	return d.items
}

var jenkinsCLIRead = regexp.MustCompile(`(?i)@(?:/etc/(?:passwd|shadow)\b|/[^\s"']*jenkins[^\s"']*/secrets(?:/|\b))`)
var jenkinsConsole = regexp.MustCompile(`(?i)(?:/script(?:text)?(?:[/?\s"'.,]|$)|\bscript console\b)`)
var jenkinsXML11 = regexp.MustCompile(`^<\?xml\s+version\s*=\s*(?:'1\.1'|"1\.1")`)

func (d *devopsCheck) jenkins(homes, logs []string) {
	for _, path := range d.paths(under(homes, "config.xml")...) {
		content, _, ok := d.read(path, configLimit, false)
		if !ok {
			continue
		}
		var cfg struct {
			Security    string   `xml:"useSecurity"`
			Signup      string   `xml:"securityRealm>disableSignup"`
			Permissions []string `xml:"authorizationStrategy>permission"`
		}
		content = jenkinsXML11.ReplaceAllString(content, `<?xml version="1.0"`)
		if err := xml.Unmarshal([]byte(content), &cfg); err != nil {
			d.src.Unavailable(path, "无法解析 Jenkins XML 配置")
			continue
		}
		if strings.EqualFold(strings.TrimSpace(cfg.Security), "false") {
			d.finding(path, "安全控制已关闭", "Jenkins 明确禁用安全控制", high)
		}
		if strings.EqualFold(strings.TrimSpace(cfg.Signup), "false") {
			d.finding(path, "开放用户注册", "Jenkins 允许自行注册", medium)
		}
		for _, entry := range cfg.Permissions {
			permission, actor, ok := strings.Cut(strings.TrimSpace(entry), ":")
			if !ok || !strings.EqualFold(actor[strings.LastIndex(actor, ":")+1:], "anonymous") {
				continue
			}
			switch permission {
			case "hudson.model.Hudson.Administer", "Overall/Administer":
				d.finding(path, "匿名管理员权限", "矩阵授权允许匿名访问管理员权限", high)
			case "hudson.model.Hudson.Read", "Overall/Read":
				d.finding(path, "匿名读取权限", "矩阵授权允许匿名读取 Jenkins", medium)
			}
		}
	}
	for _, path := range d.paths(under(homes, "init.groovy.d/*.groovy")...) {
		content, _, ok := d.read(path, configLimit, false)
		if ok && suspiciousScript(content) {
			d.finding(path, "可疑脚本", "初始化脚本或任务配置包含可疑命令执行或凭据访问", high)
		}
	}
	for _, path := range d.paths(under(homes, "secrets/master.key", "secrets/hudson.util.Secret", "credentials.xml")...) {
		resolved, ok := d.resolve(path)
		if !ok {
			continue
		}
		st, err := os.Stat(resolved)
		if err != nil {
			d.fileError(path, err)
			continue
		}
		if st.Mode().IsRegular() && worldReadable(st.Mode()) && d.secretReachable(resolved) {
			score := high
			if filepath.Base(path) == "credentials.xml" {
				score = medium
			}
			d.finding(path, "凭据文件可被其他用户读取", "Jenkins 凭据文件或主密钥具有 Unix 其他用户读取权限", score)
		}
	}
	d.logs(append(logs, under(homes, "logs/*.log", "jenkins.log")...), func(path, content string) {
		for line := range strings.SplitSeq(content, "\n") {
			if jenkinsConsole.MatchString(line) && suspiciousScript(line) {
				d.finding(path, "可疑 Script Console 执行", "Script Console 相关日志包含可疑命令", high)
			}
			if jenkinsCLIRead.MatchString(line) {
				d.finding(path, "可疑 CLI 文件读取", "日志记录了 Jenkins CLI 对敏感文件的 @ 参数引用（CVE-2024-23897 线索）", high)
			}
		}
	})
	count := 0
	for _, root := range d.paths(under(homes, "jobs")...) {
		d.walk(root, func(path string, entry os.DirEntry) bool {
			if !entry.IsDir() {
				return false
			}
			if entry.Name() == "jobs" {
				return true
			}
			if filepath.Base(filepath.Dir(path)) != "jobs" || count == pathLimit {
				return false
			}
			count++
			config := filepath.Join(path, "config.xml")
			if content, _, ok := d.read(config, configLimit, false); ok && suspiciousScript(content) {
				d.finding(config, "可疑任务配置", "Jenkins 任务配置包含可疑命令执行或凭据访问", high)
			}
			d.jenkinsBuilds(filepath.Join(path, "builds"))
			return true
		})
		if count == pathLimit {
			d.src.HitLimit(root, count, "达到 Jenkins 任务读取上限")
			break
		}
	}
}

func (d *devopsCheck) jenkinsBuilds(root string) {
	const recentBuilds = 5
	var builds []int
	for _, entry := range d.entries(root) {
		if n, err := strconv.Atoi(entry.Name()); err == nil && n > 0 && entry.IsDir() {
			builds = append(builds, n)
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(builds)))
	if len(builds) > recentBuilds {
		d.src.HitLimit(root, recentBuilds, "只检查最近的 Jenkins 构建")
		builds = builds[:recentBuilds]
	}
	for _, n := range builds {
		path := filepath.Join(root, strconv.Itoa(n), "log")
		if content, _, ok := d.read(path, logLimit, true); ok && suspiciousScript(content) {
			d.finding(path, "可疑构建行为", "构建日志包含可疑命令执行或凭据访问", high)
		}
	}
}
