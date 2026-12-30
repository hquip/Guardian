package devops

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"guardian/model"
)

func putFile(t *testing.T, root, name, value string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func expectFindings(t *testing.T, got []model.PersistenceItem, want map[string]model.RiskLevel) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("got %d findings, want %d: %+v", len(got), len(want), got)
	}
	for _, item := range got {
		if want[item.Name] != item.RiskLevel || item.Category != Part || item.Location == "" || len(item.RiskReasons) == 0 {
			t.Errorf("unexpected finding: %+v", item)
		}
	}
}

func TestDevOpsPlatforms(t *testing.T) {
	type fixture map[string]string
	tests := []struct {
		platform          string
		inspect           func(*devopsCheck, string)
		clean, suspicious fixture
		want              map[string]model.RiskLevel
	}{
		{
			platform: "Jenkins",
			inspect:  func(d *devopsCheck, dir string) { d.jenkins([]string{dir}, nil) },
			clean:    fixture{"config.xml": `<hudson><useSecurity>true</useSecurity><securityRealm><disableSignup>true</disableSignup></securityRealm></hudson>`, "jobs/simple/builds/1/log": "Finished: SUCCESS"},
			suspicious: fixture{
				"config.xml":                           `<?xml version='1.1' encoding='UTF-8'?><jenkins><useSecurity>false</useSecurity><securityRealm><disableSignup>false</disableSignup></securityRealm><authorizationStrategy><permission>hudson.model.Hudson.Administer:GROUP:anonymous</permission><permission>hudson.model.Hudson.Read:anonymous</permission></authorizationStrategy></jenkins>`,
				"init.groovy.d/start.groovy":           "new ProcessBuilder(command)",
				"jobs/folder/jobs/child/config.xml":    "<project><command>xmrig</command></project>",
				"jobs/folder/jobs/child/builds/99/log": "unexpected executable xmrig",
				"logs/jenkins.log":                     "POST /scriptText Runtime.getRuntime()\nCLI attempted @/etc/passwd\n",
			},
			want: map[string]model.RiskLevel{
				"Jenkins 安全控制已关闭": model.RiskHigh, "Jenkins 开放用户注册": model.RiskMedium,
				"Jenkins 匿名管理员权限": model.RiskHigh, "Jenkins 匿名读取权限": model.RiskMedium,
				"Jenkins 可疑脚本": model.RiskHigh, "Jenkins 可疑任务配置": model.RiskHigh, "Jenkins 可疑构建行为": model.RiskHigh,
				"Jenkins 可疑 Script Console 执行": model.RiskHigh, "Jenkins 可疑 CLI 文件读取": model.RiskHigh,
			},
		},
		{
			platform: "GitLab",
			inspect: func(d *devopsCheck, dir string) {
				d.gitlabRunner(filepath.Join(dir, "runner.toml"))
				d.gitlabServer(filepath.Join(dir, "gitlab.rb"), filepath.Join(dir, "repos"), filepath.Join(dir, "hooks"), under([]string{dir}, "logs/*.log"))
			},
			clean: fixture{
				"runner.toml":        "[[runners]]\nexecutor = 'docker'\n[runners.docker]\nprivileged = false\nvolumes = ['/cache']\n",
				"hooks/post-receive": "# xmrig is not permitted\nprintf 'normal checkout'\n",
				"logs/api.log":       "{\"path\":\"/uploads/user\",\"status\":200}\n{\"path\":\"/users/password\",\"email\":[\"[FILTERED]\"]}\n",
			},
			suspicious: fixture{
				"runner.toml": "[[runners]]\nexecutor = 'docker'\npre_build_script = '''\nobserved xmrig\n'''\n[runners.docker]\nprivileged = true\nvolumes = ['/cache', '/var/run/docker.sock:/var/run/docker.sock']\n",
				"repos/@hashed/2b/40/repository.git/custom_hooks/post-receive": "unexpected xmrig",
				"logs/api.log": "{\"path\":\"/uploads/user\",\"message\":\"DjVu detected\"}\n" +
					"{\"path\":\"/users/password\",\"params\":[{\"key\":\"test\",\"value\":\"[FILTERED]\"},{\"key\":\"user\",\"value\":{\"email\":[\"[FILTERED]\",\"[FILTERED]\"]}}]}\n" +
					"{\"event\":\"user_admin_status_updated\"}\n" +
					"{\"event\":\"project_hook_created\",\"destination\":\"localhost\"}\n" +
					strings.Repeat("authentication failed\n", 10),
			},
			want: map[string]model.RiskLevel{
				"GitLab Docker Runner 使用特权容器": model.RiskHigh, "GitLab Docker Runner 挂载敏感主机路径": model.RiskHigh,
				"GitLab Runner 可疑构建钩子": model.RiskHigh, "GitLab 可疑 Git 钩子": model.RiskHigh,
				"GitLab 可疑上传处理": model.RiskHigh, "GitLab 可疑密码重置": model.RiskHigh,
				"GitLab 管理员权限或模拟身份变更": model.RiskMedium, "GitLab Webhook 或访问令牌变更": model.RiskHigh,
				"GitLab 登录失败集中出现": model.RiskMedium,
			},
		},
		{
			platform: "Nacos",
			inspect:  func(d *devopsCheck, dir string) { d.nacos([]string{dir}, nil) },
			clean: fixture{"conf/application.properties": "nacos.core.auth.enabled=true\n# nacos.core.auth.enable.userAgentAuthWhite=true\n",
				"logs/access_log.2024-01-01.log": "GET /nacos/v1/cs/configs HTTP/1.1"},
			suspicious: fixture{"conf/application.properties": "nacos.core.auth.enabled=false\n" +
				"nacos.core.auth.plugin.nacos.token.secret.key=VGhpc0lzTXlDdXN0b21TZWNyZXRLZXkwMTIzNDU2Nzg=\n" +
				"nacos.core.auth.server.identity.key=serverIdentity\nnacos.core.auth.server.identity.value=security\n" +
				"nacos.core.auth.enable.userAgentAuthWhite=true\n",
				"logs/access_log.2024-01-01.log": "POST /nacos/v1/auth/users HTTP/1.1 User-Agent: Nacos-Server\n" +
					"GET /nacos/v1/cs/ops/derby?query=[FILTERED]\nPOST /nacos/v1/ns/raft Hessian deserialization error\n"},
			want: map[string]model.RiskLevel{
				"Nacos 关闭鉴权": model.RiskMedium, "Nacos 已知默认 JWT 密钥": model.RiskHigh,
				"Nacos 已知默认服务端身份": model.RiskHigh, "Nacos 启用 User-Agent 鉴权白名单": model.RiskHigh,
				"Nacos 可疑 User-Agent 鉴权绕过": model.RiskHigh, "Nacos 用户创建请求": model.RiskMedium,
				"Nacos Derby SQL API 访问": model.RiskMedium, "Nacos 可疑 Derby SQL API 请求": model.RiskHigh,
				"Nacos Raft API 访问": model.RiskMedium, "Nacos 可疑 Raft 反序列化": model.RiskHigh,
			},
		},
		{
			platform: "XXL-JOB",
			inspect:  func(d *devopsCheck, dir string) { d.xxlJob([]string{dir}, nil, nil) },
			clean:    fixture{"application.properties": "xxl.job.accessToken=deployment-specific\n", "logs/jobhandler/2024/1.log": "GLUE_SHELL\nBuild complete"},
			suspicious: fixture{
				"application.yaml":           "xxl:\n  job:\n    accessToken: ''\n",
				"application.properties":     "xxl.job.accessToken=default_token\n",
				"logs/jobhandler/2024/1.log": "POST /run HTTP/1.1\n{\"glueType\":\"GLUE_SHELL\",\"glueSource\":\"unexpected xmrig\"}\n",
			},
			want: map[string]model.RiskLevel{
				"XXL-JOB 执行器令牌为空": model.RiskHigh, "XXL-JOB 执行器使用默认令牌": model.RiskMedium,
				"XXL-JOB 可疑 GLUE 任务": model.RiskHigh, "XXL-JOB 可疑执行器 /run 请求": model.RiskHigh,
			},
		},
		{
			platform: "Zabbix",
			inspect: func(d *devopsCheck, dir string) {
				d.zabbix(under([]string{dir}, "*.conf"), under([]string{dir}, "*.log"))
			},
			clean: fixture{"zabbix_agentd.conf": "# AllowKey=system.run[*]\nServer=127.0.0.1\nUserParameter=disk.used,df -P\n", "zabbix_agentd.log": "agent started"},
			suspicious: fixture{
				"zabbix_agentd.conf": "EnableRemoteCommands=1\nAllowKey=system.run[*]\nAllowRoot=1\nServer=127.0.0.1, 0.0.0.0/0\nUserParameter=rogue,xmrig\n",
				"zabbix_agentd.log":  "system.run[unexpected xmrig]\nindex_sso.php invalid session signature\n" + strings.Repeat("login failed\n", 10),
			},
			want: map[string]model.RiskLevel{
				"Zabbix 代理允许远程命令": model.RiskHigh, "Zabbix 代理允许任意 system.run": model.RiskHigh,
				"Zabbix 允许以 root 运行": model.RiskMedium, "Zabbix 接受任意来源连接": model.RiskMedium,
				"Zabbix 可疑 UserParameter": model.RiskHigh, "Zabbix 可疑 system.run 命令": model.RiskHigh,
				"Zabbix 可疑 SAML 会话访问": model.RiskMedium, "Zabbix 登录失败集中出现": model.RiskMedium,
			},
		},
		{
			platform: "Grafana",
			inspect: func(d *devopsCheck, dir string) {
				d.grafana(under([]string{dir}, "*.ini"), under([]string{dir}, "*.log"), []string{dir})
			},
			clean: fixture{"grafana.ini": "[other]\nenabled = true\norg_role = Admin\nadmin_password = admin\n[auth.anonymous]\nenabled = false\n[alerting]\nenabled = false\n[unified_alerting]\nenabled = true\n",
				"grafana.log": "method=GET path=/public/plugins/panel/module.js status=200\nmethod=GET path=/api/alertmanager/grafana/api/v2/silences status=200\nmethod=POST path=/api/alertmanager/grafana/api/v2/silences status=400\n"},
			suspicious: fixture{
				"grafana.ini": "[auth.anonymous]\nenabled = true\norg_role = Editor\n[users]\nallow_sign_up = true\n[security]\nadmin_password = admin\ndisable_brute_force_login_protection = true\n[plugins]\nallow_loading_unsigned_plugins = demo\n[unified_alerting]\nenabled = false\n",
				"grafana.log": "method=GET path=/public/plugins/demo/..%2f[FILTERED]\nalert rule deleted\n" + strings.Repeat("Invalid username or password\n", 10),
			},
			want: map[string]model.RiskLevel{
				"Grafana 允许匿名访问": model.RiskHigh, "Grafana 开放用户注册": model.RiskMedium, "Grafana 配置默认管理员密码": model.RiskHigh,
				"Grafana 关闭登录爆破保护": model.RiskMedium, "Grafana 允许加载未签名插件": model.RiskHigh, "Grafana 告警功能关闭": model.RiskMedium,
				"Grafana 可疑插件路径遍历": model.RiskHigh, "Grafana 告警静默或规则变更": model.RiskMedium, "Grafana 登录失败集中出现": model.RiskMedium,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.platform, func(t *testing.T) {
			for _, state := range []struct {
				name  string
				files fixture
				want  map[string]model.RiskLevel
			}{{name: "absent"}, {name: "clean", files: tt.clean}, {name: "suspicious", files: tt.suspicious, want: tt.want}} {
				t.Run(state.name, func(t *testing.T) {
					root := t.TempDir()
					for path, contents := range state.files {
						putFile(t, root, path, contents, 0600)
					}
					tracker := model.NewSourceTracker()
					d := devopsCheck{platform: tt.platform, src: tracker.Scope(model.DimPersistence, Part)}
					tt.inspect(&d, root)
					expectFindings(t, d.items, state.want)
					if state.files == nil && len(tracker.List()) != 0 {
						t.Fatalf("absent platforms should not report file errors: %+v", tracker.List())
					}
				})
			}
		})
	}
}

func TestDevOpsSourceErrorsAndBounds(t *testing.T) {
	root := t.TempDir()
	path := putFile(t, root, "broken.toml", "[[runners]\n", 0600)
	log := putFile(t, root, "large.log", "truncated-line\nlast line\n", 0600)
	tracker := model.NewSourceTracker()
	d := devopsCheck{platform: "GitLab", src: tracker.Scope(model.DimPersistence, Part)}
	d.gitlabRunner(path)
	d.gitlabRunner(root)
	if got, _, ok := d.read(log, 12, true); !ok || got != "last line\n" {
		t.Fatalf("expected a bounded complete tail, got %q (ok=%t)", got, ok)
	}
	if got, _, ok := d.read(log, 12, false); ok || got != "" {
		t.Fatalf("truncated configuration cannot be treated as completely read, got %q (ok=%t)", got, ok)
	}
	states := map[string]model.SourceState{}
	for _, status := range tracker.List() {
		states[status.Source] = status.Status
	}
	for name, want := range map[string]model.SourceState{path: model.SourceUnavailable, root: model.SourceNoPermission, log: model.SourceHitLimit} {
		if states[name] != want {
			t.Errorf("source %s status = %s, want %s", name, states[name], want)
		}
	}
}

func TestJenkinsStandaloneDefaultHome(t *testing.T) {
	t.Setenv("JENKINS_HOME", "")
	scannerHome := t.TempDir()
	t.Setenv("HOME", scannerHome)
	t.Setenv("USERPROFILE", scannerHome)
	unrelated := putFile(t, scannerHome, ".jenkins/config.xml", "<jenkins><useSecurity>false</useSecurity></jenkins>", 0600)
	home := t.TempDir()
	path := putFile(t, home, ".jenkins/config.xml", "<jenkins><useSecurity>false</useSecurity></jenkins>", 0600)
	workdir := t.TempDir()
	war := filepath.Join(t.TempDir(), "jenkins.war")
	items := collectJenkins(model.NewSourceTracker().Scope(model.DimPersistence, Part), []devopsProcess{
		{args: []string{"java", "-jar", war}, cwd: workdir, home: home},
	})
	found := false
	for _, item := range items {
		if item.Location == unrelated {
			t.Errorf("read scanner home instead of standalone Jenkins home")
		}
		if item.Location == path && item.RiskLevel == model.RiskHigh {
			found = true
		}
	}
	if !found {
		t.Fatalf("standalone Jenkins home config not reported: %+v", items)
	}
}

func TestXXLJobReadsNewestLogsAtLimit(t *testing.T) {
	root := t.TempDir()
	for i := range pathLimit {
		putFile(t, root, fmt.Sprintf("jobhandler/2025-01-01/%d.log", i+1), "Finished", 0600)
	}
	for i := range pathLimit {
		putFile(t, root, fmt.Sprintf("jobhandler/2025-01-02/%d.log", i+1), "Finished", 0600)
	}
	newest := putFile(t, root, fmt.Sprintf("jobhandler/2025-01-02/%d.log", pathLimit+1), "GLUE_SHELL unexpected xmrig", 0600)
	d := devopsCheck{platform: "XXL-JOB"}
	d.xxlJob([]string{root}, nil, nil)
	expectFindings(t, d.items, map[string]model.RiskLevel{"XXL-JOB 可疑 GLUE 任务": model.RiskHigh})
	if len(d.items) == 1 && d.items[0].Location != newest {
		t.Errorf("got %q, want newest log %q", d.items[0].Location, newest)
	}
}

func TestFindingUpgradesHigherRiskDuplicate(t *testing.T) {
	d := devopsCheck{platform: "XXL-JOB"}
	d.finding("executor.log", "request", "medium evidence", medium)
	d.finding("other.log", "request", "different source", medium)
	d.finding("executor.log", "request", "high evidence", high)
	d.finding("executor.log", "request", "later medium evidence", medium)
	if len(d.items) != 2 {
		t.Fatalf("expected two unique findings, got %+v", d.items)
	}
	item := d.items[0]
	if item.RiskLevel != model.RiskHigh || item.RiskScore != high || len(item.RiskReasons) != 1 || item.RiskReasons[0] != "high evidence" {
		t.Fatalf("duplicate did not retain highest risk evidence: %+v", item)
	}
}

func TestZabbixReadsIncludeDirectory(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "custom")
	path := putFile(t, root, "zabbix_agentd.conf", "Include="+dir+"\n", 0600)
	included := putFile(t, root, "custom/rules.conf", "AllowKey=system.run[*]\n", 0600)
	putFile(t, root, "custom/nested/ignored.conf", "EnableRemoteCommands=1\n", 0600)
	tracker := model.NewSourceTracker()
	d := devopsCheck{src: tracker.Scope(model.DimPersistence, Part), platform: "Zabbix"}
	d.zabbix([]string{path}, nil)
	expectFindings(t, d.items, map[string]model.RiskLevel{"Zabbix 代理允许任意 system.run": model.RiskHigh})
	if len(d.items) == 1 && d.items[0].Location != included {
		t.Errorf("got %q, want included config %q", d.items[0].Location, included)
	}
	for _, status := range tracker.List() {
		if status.Incomplete() {
			t.Errorf("unexpected source status: %+v", status)
		}
	}
}

func TestZabbixIncludeWildcardSkipsMatchingDirectories(t *testing.T) {
	root := t.TempDir()
	pattern := filepath.Join(root, "custom", "*.conf")
	path := putFile(t, root, "zabbix_agentd.conf", "Include="+pattern+"\n", 0600)
	included := putFile(t, root, "custom/rules.conf", "AllowRoot=1\n", 0600)
	putFile(t, root, "custom/ignored.conf/nested.conf", "EnableRemoteCommands=1\n", 0600)
	tracker := model.NewSourceTracker()
	d := devopsCheck{src: tracker.Scope(model.DimPersistence, Part), platform: "Zabbix"}
	d.zabbix([]string{path}, nil)
	expectFindings(t, d.items, map[string]model.RiskLevel{"Zabbix 允许以 root 运行": model.RiskMedium})
	if len(d.items) == 1 && d.items[0].Location != included {
		t.Errorf("got %q, want included config %q", d.items[0].Location, included)
	}
	for _, status := range tracker.List() {
		if status.Incomplete() {
			t.Errorf("unexpected source status: %+v", status)
		}
	}
}

func TestJavaPropertiesSeparators(t *testing.T) {
	got := properties(" # comment\n! comment\r\nequals=one\ncolon:two\nspace three\n\ttab\tfour\nform\ffive\nspaced \t: six\nencoded: abc==\nempty\n")
	want := map[string]string{
		"equals": "one", "colon": "two", "space": "three", "tab": "four", "form": "five",
		"spaced": "six", "encoded": "abc==", "empty": "",
	}
	if !maps.Equal(got, want) {
		t.Errorf("properties = %v, want %v", got, want)
	}
}

func TestDevOpsUnreadableFile(t *testing.T) {
	path := putFile(t, t.TempDir(), "grafana.ini", "[security]\nadmin_password = admin\n", 0000)
	if file, err := os.Open(path); err == nil {
		file.Close()
		t.Skip("test account can read files without the read mode bit")
	}
	tracker := model.NewSourceTracker()
	d := devopsCheck{platform: "Grafana", src: tracker.Scope(model.DimPersistence, Part)}
	d.grafana([]string{path}, nil, nil)
	if sources := tracker.List(); len(sources) != 1 || sources[0].Status != model.SourceNoPermission {
		t.Fatalf("unreadable source was not recorded: %+v", sources)
	}
	expectFindings(t, d.items, nil)
}

func TestGitLabAuditPasswordReset(t *testing.T) {
	d := devopsCheck{platform: "GitLab"}
	d.gitlabLog("audit.json", `{"detail":{"custom_message":"Ask for password reset","target_details":"[\"[FILTERED]\"]"}}`)
	expectFindings(t, d.items, nil)
	d.gitlabLog("audit.json", `{"detail":{"custom_message":"Ask for password reset","target_details":"[\"[FILTERED]\",\"[FILTERED]\"]"}}`)
	expectFindings(t, d.items, map[string]model.RiskLevel{"GitLab 可疑密码重置": model.RiskHigh})
}

func permissionTestRoot(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("requires Unix permissions")
	}
	root, err := os.MkdirTemp("/tmp", "guardian-devops-permissions-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	if err := os.Chmod(root, 0711); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestDevOpsWorldReadableSecrets(t *testing.T) {
	root := permissionTestRoot(t)
	d := devopsCheck{platform: "GitLab"}
	path := putFile(t, root, "config.toml", "[[runners]]\nexecutor = 'shell'\ntoken = 'placeholder'\n", 0644)
	d.gitlabRunner(path)
	expectFindings(t, d.items, map[string]model.RiskLevel{"GitLab Runner Token 文件可被其他用户读取": model.RiskMedium})
	d = devopsCheck{platform: "Grafana"}
	putFile(t, root, "datasources/datasource.yaml", "datasources:\n  - name: internet\n    secureJsonData:\n      basicAuthPassword: placeholder\n", 0644)
	d.grafana(nil, nil, []string{root})
	expectFindings(t, d.items, map[string]model.RiskLevel{"Grafana 数据源凭据可被其他用户读取": model.RiskMedium})
	d = devopsCheck{platform: "Jenkins"}
	putFile(t, root, "secrets/master.key", "placeholder", 0644)
	if err := os.Chmod(filepath.Join(root, "secrets"), 0700); err != nil {
		t.Fatal(err)
	}
	d.jenkins([]string{root}, nil)
	expectFindings(t, d.items, nil)
}

func TestDevOpsWorldReadableFollowsSymlinkTarget(t *testing.T) {
	root := permissionTestRoot(t)
	target := putFile(t, root, "public.toml", "[[runners]]\nexecutor = 'shell'\ntoken = 'placeholder'\n", 0644)
	private := filepath.Join(root, "private")
	if err := os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(private, "config.toml")
	if err := os.Symlink(target, alias); err != nil {
		t.Fatal(err)
	}
	d := devopsCheck{platform: "GitLab"}
	d.gitlabRunner(alias)
	expectFindings(t, d.items, map[string]model.RiskLevel{"GitLab Runner Token 文件可被其他用户读取": model.RiskMedium})
}

func TestDevOpsWorldReadRequiresTraversableAncestors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires Unix permissions")
	}
	root := t.TempDir()
	path := putFile(t, root, "subdir/config.toml", "[[runners]]\nexecutor = 'shell'\ntoken = 'placeholder'\n", 0644)
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	d := devopsCheck{platform: "GitLab"}
	d.gitlabRunner(path)
	expectFindings(t, d.items, nil)
}
