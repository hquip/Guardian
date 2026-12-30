package dataai

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"guardian/model"
)

func fixture(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func testCheck(name string) *check {
	return &check{
		src: model.NewSourceTracker().Scope(model.DimPersistence, Part), name: name,
		probe: func(string) (probeResult, bool) { return probeResult{}, false },
	}
}

func requireFindings(t *testing.T, c *check, level model.RiskLevel, names ...string) {
	t.Helper()
	for _, name := range names {
		found := false
		for _, item := range c.items {
			if item.Name == c.name+" "+name && item.Category == Part && item.RiskLevel == level && len(item.RiskReasons) > 0 {
				found = true
			}
		}
		if !found {
			t.Errorf("missing %s %q in %+v", level, name, c.items)
		}
	}
}

func TestServiceChecks(t *testing.T) {
	cases := []struct {
		name   string
		check  func(*check, service)
		clean  map[string]string
		risky  map[string]string
		high   []string
		medium []string
	}{
		{
			"ActiveMQ", activeMQ,
			map[string]string{
				"activemq.xml":            `<beans><!-- <simpleAuthenticationPlugin allowAnonymous="true"/> --><broker><plugins><jaasAuthenticationPlugin/></plugins></broker></beans>`,
				"jetty.xml":               `<beans><property name="host" value="0.0.0.0"/><property value="true" name="authenticate"/></beans>`,
				"webapps/admin/index.jsp": "<p>Console</p>",
			},
			map[string]string{
				"activemq.xml":            `<beans><broker><!-- <jaasAuthenticationPlugin/> --></broker></beans>`,
				"jetty.xml":               `<beans><property value="false" name="authenticate"/></beans>`,
				"jetty-realm.properties":  "admin: admin,admin\n",
				"broker.xml":              `<configuration><core><security-enabled>false</security-enabled></core></configuration>`,
				"broker.log":              "FileSystemXmlApplicationContext\nMOVE /fileserver/\n" + strings.Repeat("User name or password is invalid\n", 10),
				"webapps/custom/app.jspx": "ProcessBuilder(",
			},
			[]string{"默认账号凭据", "Broker 未要求认证", "Web 控制台未要求认证", "CVE-2023-46604 相关日志", "CVE-2016-3088 相关日志", "集中认证失败", "疑似 JSP WebShell"},
			nil,
		},
		{
			"RabbitMQ", rabbitMQ,
			map[string]string{"rabbitmq.conf": "# loopback_users = none\nloopback_users.guest = true", "rabbitmq.config": "% {loopback_users, []}", ".erlang.cookie": "KTVPPFSTMQSVQRSYAMIL", "rabbit.log": "PLAIN login refused\n"},
			map[string]string{"rabbitmq.conf": "loopback_users.guest = false", "rabbitmq.config": "[{rabbit, [{loopback_users, []}]}].", ".erlang.cookie": "guest", "rabbit.log": strings.Repeat("PLAIN login refused\n", 10) + "deleting vhost\nsetting user tags to [administrator]\n"},
			[]string{"guest 允许远程登录", "Erlang cookie 过弱", "集中认证失败"},
			[]string{"删除 RabbitMQ 资源", "管理员账号变更"},
		},
		{
			"RocketMQ", rocketMQ,
			map[string]string{"broker.conf": "aclEnable = true\nrocketmqHome=/opt/rocketmq", "plain_acl.yml": "accounts:\n- accessKey: RocketMQ\n  secretKey: different-secret\n"},
			map[string]string{"broker.conf": "# aclEnable=true\nfilterServerNums=1;", "plain_acl.yml": "accounts:\n- accessKey: rocketmq2\n  secretKey: '12345678'\n", "rocket.log": "UPDATE_BROKER_CONFIG rocketmqHome\nDELETE_TOPIC_IN_BROKER\n" + strings.Repeat("AclException\n", 10)},
			[]string{"Broker ACL 未启用", "Broker 配置含命令迹象", "默认 ACL 密钥", "可疑服务配置更新", "集中认证失败"},
			[]string{"删除主题记录"},
		},
		{
			"Kafka", kafka,
			map[string]string{"server.properties": "listeners=PLAINTEXT://127.0.0.1:9092\n# sasl.jaas.config=JndiLoginModule", "connect-standalone.properties": "listeners=http://127.0.0.1:8083", "broker.log": "Started Kafka Server\n"},
			map[string]string{"server.properties": "listeners=PLAINTEXT://:9092\nallow.everyone.if.no.acl.found=true", "connect-distributed.properties": "listeners=http://0.0.0.0:8083", "broker.log": "sasl.jaas.config JndiLoginModule\nDeleting topic\n" + strings.Repeat("SaslAuthenticationException\n", 10)},
			[]string{"Broker 明文开放监听", "无 ACL 时放行", "Connect REST 未配置认证扩展", "CVE-2023-25194 相关日志", "集中认证失败"},
			[]string{"删除主题记录"},
		},
		{
			"Elasticsearch", elasticsearch,
			map[string]string{"elasticsearch.yml": "xpack.security.enabled: true\nnetwork.host: _site_", "elastic.log": "authentication of test was terminated\n"},
			map[string]string{"elasticsearch.yml": "xpack.security.enabled: false\nnetwork.host: _site_\nscript.inline: true", "elastic.log": "DELETE /_all\nreadme_to_recover\nProcessBuilder\ndeleting index\n" + strings.Repeat("failed to authenticate user\n", 10)},
			[]string{"安全认证已关闭", "旧版脚本高风险设置", "疑似勒索索引名称", "批量删除索引", "可疑脚本执行", "集中认证失败"},
			[]string{"删除索引记录"},
		},
		{
			"Hadoop", hadoop,
			map[string]string{"core-site.xml": `<configuration><property><name>hadoop.security.authentication</name><value>kerberos</value></property></configuration>`, "yarn-site.xml": `<configuration><property><name>yarn.resourcemanager.webapp.address</name><value>0.0.0.0:8088</value></property></configuration>`},
			map[string]string{"core-site.xml": `<configuration><property><name>hadoop.http.authentication.simple.anonymous.allowed</name><value>true</value></property></configuration>`, "yarn-site.xml": `<configuration><property><name>yarn.resourcemanager.webapp.address</name><value>0.0.0.0:8088</value></property></configuration>`, "audit.log": "Submitted application application_1_1 xmrig\ncmd=delete src=/\n"},
			[]string{"允许匿名 HTTP 请求", "YARN Web 面开放", "YARN 应用命令执行迹象"},
			[]string{"HDFS 删除记录"},
		},
		{
			"Jupyter", jupyter,
			map[string]string{"jupyter_server_config.py": "c.IdentityProvider.token = ''\nc.PasswordIdentityProvider.hashed_password = 'not-a-real-hash'\n", "jpserver-9.json": `{"url":"http://127.0.0.1:8888/","token":""}`, "report.ipynb": `{"cells":[{"cell_type":"markdown","source":"xmrig documentation"}]}`},
			map[string]string{"jupyter_server_config.json": `{"IdentityProvider":{"token":""},"ServerApp":{"disable_check_xsrf":true,"allow_root":true,"ip":"0.0.0.0"}}`, "jpserver-9.json": `{"url":"http://0.0.0.0:8888/","token":"","password":false}`, "report.ipynb": `{"cells":[{"cell_type":"code","source":["# /dev/tcp/ indicator"]}]}`, "jupyter.log": "kernel event: xmrig\n"},
			[]string{"认证令牌为空", "XSRF 检查已关闭", "允许 root 且通配监听", "运行时未要求认证", "最近更新的 Notebook 包含可疑代码", "Jupyter 终端或内核异常"},
			nil,
		},
		{
			"Ollama", ollama,
			map[string]string{"ollama.service": "[Service]\nEnvironment=OLLAMA_HOST=127.0.0.1:11434\n", "server.log": `[GIN] 2025/01/01 - 10:00:00 | 200 | 0.01s | 127.0.0.1 | POST "/api/pull"`},
			map[string]string{"ollama.service": "[Service]\nEnvironment=\"OLLAMA_HOST=[::]:11434\" \"OLLAMA_ORIGINS=*\"\n", "server.log": "[GIN] | 200 | 0.01s | 192.0.2.1 | POST \"/api/pull\"\n/api/blobs: invalid digest /etc/passwd"},
			[]string{"允许任意跨域来源", "未认证接口在通配地址监听", "CVE-2024-37032 相关日志"},
			[]string{"远程模型变更请求"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []string{"clean", "risky", "missing"} {
				t.Run(mode, func(t *testing.T) {
					dir := t.TempDir()
					s := service{name: tc.name}
					files := tc.clean
					if mode == "risky" {
						files = tc.risky
					}
					if mode == "missing" {
						s.configs = []string{filepath.Join(dir, "missing")}
						files = nil
					}
					for name, body := range files {
						path := fixture(t, dir, name, body)
						switch {
						case strings.HasPrefix(name, "webapps/"):
							s.extras = append(s.extras, filepath.Join(dir, "webapps"))
						case strings.HasSuffix(name, ".log"):
							s.logs = append(s.logs, path)
						case name == ".erlang.cookie", strings.HasPrefix(name, "jpserver-"), strings.HasSuffix(name, ".ipynb"):
							s.extras = append(s.extras, path)
						default:
							s.configs = append(s.configs, path)
						}
					}
					c := testCheck(tc.name)
					tc.check(c, s)
					if mode == "risky" {
						requireFindings(t, c, model.RiskHigh, tc.high...)
						requireFindings(t, c, model.RiskMedium, tc.medium...)
					} else if len(c.items) != 0 {
						t.Fatalf("unexpected findings: %+v", c.items)
					}
					if mode == "missing" {
						list := c.src.RecordedSources()
						if len(list) != 1 || list[0].Status != model.SourceNotFound {
							t.Fatalf("unexpected source status: %+v", list)
						}
					}
				})
			}
		})
	}
}

func TestSourceLimitsAndErrors(t *testing.T) {
	dir := t.TempDir()
	log := fixture(t, dir, "log", "head-line\nfirst\nlast\n")
	c := testCheck("test")
	if b, _, ok := c.read(log, 11, true); !ok || string(b) != "first\nlast\n" {
		t.Fatalf("log tail = %q, %v", b, ok)
	}
	if _, _, ok := c.read(log, 11, false); ok {
		t.Fatal("truncated configuration used for findings")
	}
	c.read(dir, configLimit, false)
	c.fileError("permission-denied", os.ErrPermission)
	c.fileError("io-error", errors.New("input/output error"))
	var want = []model.SourceState{model.SourceHitLimit, model.SourceHitLimit, model.SourceNoPermission, model.SourceNoPermission, model.SourceUnavailable}
	for i, status := range c.src.RecordedSources() {
		if status.Status != want[i] {
			t.Errorf("source %d = %v, want %v", i, status.Status, want[i])
		}
	}
	for i := range pathLimit + 2 {
		fixture(t, dir, filepath.Join("opt", "x"+strings.Repeat("a", i)+".log"), "")
	}
	if got := c.paths([]string{filepath.Join(dir, "op*", "*.log")}); len(got) != pathLimit {
		t.Errorf("glob got %d paths", len(got))
	}
}

func TestCookieModeAndOldNotebook(t *testing.T) {
	dir := t.TempDir()
	path := fixture(t, dir, ".erlang.cookie", "QWERTYUIOPASDFGHJKLZXCVBNM")
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		c := testCheck("RabbitMQ")
		rabbitMQ(c, service{extras: []string{path}})
		requireFindings(t, c, model.RiskHigh, "Erlang cookie 权限过宽")
	}
	path = fixture(t, dir, "old.ipynb", `{"cells":[{"cell_type":"code","source":"xmrig"}]}`)
	old := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	c := testCheck("Jupyter")
	c.notebook(path)
	if len(c.items) != 0 {
		t.Fatalf("unexpected findings: %+v", c.items)
	}
}

func TestAuthBurstWindow(t *testing.T) {
	re := regexp.MustCompile("denied")
	nine := strings.Repeat("denied\n", 9)
	if authBurst(nine, re) || authBurst(nine+strings.Repeat("OK\n", 200)+"denied\n", re) || !authBurst(nine+strings.Repeat("OK\n", 190)+"denied\n", re) {
		t.Fatal("unexpected authentication burst detection")
	}
}

func TestRuntimeResponses(t *testing.T) {
	c := testCheck("Hadoop")
	c.yarnResponse([]byte(`{"apps":null}`))
	c.yarnResponse([]byte(`{"apps":{"app":[{"name":"xmrig"}]}}`))
	c.yarnResponse([]byte(`{"unrelated":true}`))
	requireFindings(t, c, model.RiskMedium, "匿名读取应用列表")
	requireFindings(t, c, model.RiskHigh, "可疑 YARN 应用")
	if got := c.src.RecordedSources(); len(got) != 3 || got[2].Status != model.SourceUnavailable {
		t.Fatalf("sources = %+v", got)
	}
	c = testCheck("Ollama")
	c.ollamaResponse([]byte(`{"models":[]}`))
	c.ollamaResponse([]byte(`{}`))
	requireFindings(t, c, model.RiskHigh, "匿名读取模型列表")
	if got := c.src.RecordedSources(); len(got) != 2 || got[1].Status != model.SourceUnavailable {
		t.Fatalf("sources = %+v", got)
	}
	c = testCheck("Elasticsearch")
	c.probe = func(endpoint string) (probeResult, bool) {
		if endpoint != elasticEndpoint {
			t.Fatalf("unexpected probe: %s", endpoint)
		}
		return probeResult{kind: "Elasticsearch", body: []byte("please_read_me\n")}, true
	}
	elasticsearch(c, service{})
	requireFindings(t, c, model.RiskMedium, "匿名读取索引")
	requireFindings(t, c, model.RiskHigh, "疑似勒索索引")
	if _, ok := c.probeLocal("http://example.invalid/"); ok {
		t.Fatal("non-local endpoint was accepted")
	}
}

func TestProcessDiscovery(t *testing.T) {
	for _, tc := range []struct {
		args []string
		id   int
	}{
		{nil, -1},
		{[]string{"java", "-Dactivemq.base=/opt/custom"}, activeID},
		{[]string{"beam.smp", "-s", "rabbit"}, rabbitID},
		{[]string{"java", "org.apache.rocketmq.broker.BrokerStartup"}, rocketID},
		{[]string{"java", "kafka.Kafka"}, kafkaID},
		{[]string{"java", "org.elasticsearch.bootstrap.Elasticsearch"}, elasticID},
		{[]string{"java", "org.elasticsearch.server/org.elasticsearch.bootstrap.Elasticsearch"}, elasticID},
		{[]string{"java", "org.apache.hadoop.hdfs.server.namenode.NameNode"}, hadoopID},
		{[]string{"python3", "jupyter-lab"}, jupyterID},
		{[]string{"ollama", "serve"}, ollamaID},
		{[]string{"ollama", "run"}, -1},
	} {
		if got := identify(tc.args); got != tc.id {
			t.Errorf("identify(%v) = %d, want %d", tc.args, got, tc.id)
		}
	}
	dir := t.TempDir()
	c := testCheck("RocketMQ")
	s := service{}
	c.processConfig(rocketID, &s, []string{"java", "org.apache.rocketmq.broker.BrokerStartup", "-c", "custom.conf"}, nil, "PID 1", func() (string, error) { return dir, nil })
	if len(s.configs) != 2 || s.configs[0] != filepath.Join(dir, "custom.conf") {
		t.Fatalf("configs = %v", s.configs)
	}
	fixture(t, dir, "elasticsearch.yml", "network.host: 0.0.0.0\nxpack.security.enabled: true\n")
	c = testCheck("Elasticsearch")
	c.processConfig(elasticID, &service{}, []string{"java"}, map[string]string{"ES_PATH_CONF": dir, "xpack.security.enabled": "false"}, "PID 2", nil)
	requireFindings(t, c, model.RiskHigh, "安全认证已关闭")
	c = testCheck("Jupyter")
	c.processConfig(jupyterID, &service{}, []string{"jupyter-lab", "--allow-root", "--ip", "0.0.0.0", "--IdentityProvider.token=''"}, nil, "PID 2", nil)
	requireFindings(t, c, model.RiskHigh, "认证令牌为空", "允许 root 且通配监听")
}
