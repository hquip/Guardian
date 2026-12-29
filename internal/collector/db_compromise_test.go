package collector

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"
)

const dbFixtureSecret = "fixture-private-password"

func dbFixture(t *testing.T, path, contents string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func dbCheckFixture(t *testing.T, name string, check func(*dbCheck)) ([]PersistenceItem, []SourceStatus) {
	t.Helper()
	tracker := NewSourceTracker()
	var items []PersistenceItem
	WithSourceTracker(tracker, func() {
		d := dbCheck{src: SourceFor(DimPersistence, dbCompromisePart), engine: name}
		check(&d)
		items = d.items
	})
	status := tracker.List()
	encoded, err := json.Marshal(struct {
		Items  []PersistenceItem
		Status []SourceStatus
	}{items, status})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), dbFixtureSecret) {
		t.Fatal("database collection exposed sensitive fixture data")
	}
	for _, s := range status {
		if !s.Valid() || s.Part != dbCompromisePart || s.Dimension != DimPersistence {
			t.Fatalf("incorrect source status: %+v", s)
		}
	}
	return items, status
}

func dbAssertFindings(t *testing.T, items []PersistenceItem, names ...string) {
	t.Helper()
	for _, name := range names {
		var found bool
		for _, item := range items {
			if strings.HasSuffix(item.Name, " "+name) && item.RiskScore > 0 && item.Location != "" {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing %q in %+v", name, items)
		}
	}
}

func dbAssertState(t *testing.T, statuses []SourceStatus, name string, state SourceState) {
	t.Helper()
	n := 0
	for _, s := range statuses {
		if s.Source == name {
			if s.Status != state {
				t.Errorf("source %q: got %q, want %q", name, s.Status, state)
			}
			n++
		}
	}
	if n != 1 {
		t.Errorf("source %q: got %d status records, want 1", name, n)
	}
}

func TestDBMySQL(t *testing.T) {
	dir := t.TempDir()
	plugins := t.TempDir()
	dbFixture(t, filepath.Join(plugins, "lib_mysqludf_sys.so"), "")
	dbFixture(t, filepath.Join(plugins, "other.dll"), "")
	dbFixture(t, filepath.Join(plugins, "semisync_source.so"), "")
	dbFixture(t, filepath.Join(plugins, "rewriter.so"), "")
	dbFixture(t, filepath.Join(plugins, "type_mysql_json.so"), "")
	dbFixture(t, filepath.Join(plugins, "component_keyring_file.so"), "")
	dbFixture(t, filepath.Join(plugins, "component_keyring_encrypted_file.so"), "")
	dbFixture(t, filepath.Join(plugins, "component_keyring_oci.so"), "")
	unknownComponent := dbFixture(t, filepath.Join(plugins, "component_evil.so"), "")
	config := dbFixture(t, filepath.Join(dir, "my.cnf"), "[client]\npassword="+dbFixtureSecret+
		"\n[mysqld]\nsecure-file-priv=\"\" # unset\nbind-address=0.0.0.0\ndatadir="+dir+"\nplugin-dir="+plugins+
		"\ngeneral-log=ON\ngeneral-log-file=general.log\nslow_query_log=1\nslow_query_log_file=queries.log\nlog-error=error.log\n")
	general := dbFixture(t, filepath.Join(dir, "general.log"), "Query INTO OUTFILE \nQuery CREATE FUNCTION example RETURNS INTEGER\nSONAME 'example.so';\n"+
		"Query CREATE EVENT\nQuery CREATE TRIGGER\nQuery GRANT ALL password "+dbFixtureSecret+"\n")
	slow := dbFixture(t, filepath.Join(dir, "queries.log"), "Query INTO DUMPFILE\nQuery LOAD_FILE(example)\nQuery sys_exec(test)\n")
	errlog := dbFixture(t, filepath.Join(dir, "error.log"), strings.Repeat("Access denied for user '"+dbFixtureSecret+"'\n", dbAuthThreshold))
	items, statuses := dbCheckFixture(t, "MySQL", func(d *dbCheck) {
		d.mysqlFiles([]string{config}, nil, nil)
	})
	dbAssertFindings(t, items, "secure_file_priv 为空", "监听全部地址", "可疑 UDF 库", "非标准插件库",
		"INTO OUTFILE", "INTO DUMPFILE", "LOAD_FILE", "CREATE FUNCTION … SONAME", "sys_eval/sys_exec",
		"CREATE EVENT", "CREATE TRIGGER", "GRANT ALL", "集中认证失败")
	for _, path := range []string{config, plugins, general, slow, errlog} {
		dbAssertState(t, statuses, path, SourceRead)
	}
	pluginFindings := make(map[string]bool)
	for _, item := range items {
		if filepath.Dir(item.Location) == plugins {
			pluginFindings[item.Location] = true
		}
	}
	if len(pluginFindings) != 3 || !pluginFindings[unknownComponent] {
		t.Fatalf("unexpected plugin findings: %v", pluginFindings)
	}
}

func TestDBMySQLRelativePluginDir(t *testing.T) {
	for _, withBase := range []bool{true, false} {
		dir := t.TempDir()
		base := t.TempDir()
		cfg := "[mysqld]\ndatadir=" + dir + "\nplugin_dir=lib\n"
		pluginDir := filepath.Join(dir, "lib")
		if withBase {
			cfg += "basedir=" + base + "\n"
			pluginDir = filepath.Join(base, "lib")
		}
		if err := os.Mkdir(pluginDir, 0700); err != nil {
			t.Fatal(err)
		}
		library := dbFixture(t, filepath.Join(pluginDir, "fixture_udf.so"), "")
		config := dbFixture(t, filepath.Join(dir, "my.cnf"), cfg)
		items, statuses := dbCheckFixture(t, "MySQL", func(d *dbCheck) {
			d.mysqlFiles([]string{config}, nil, nil)
		})
		dbAssertState(t, statuses, pluginDir, SourceRead)
		dbAssertFindings(t, items, "可疑 UDF 库")
		if len(items) != 1 || items[0].Location != library {
			t.Fatalf("basedir configured: %t; unexpected plugin findings: %+v", withBase, items)
		}
	}
}

func TestDBMySQLRelativePluginDirUsesFinalBase(t *testing.T) {
	dir := t.TempDir()
	originalBase, finalBase := t.TempDir(), t.TempDir()
	for _, base := range []string{originalBase, finalBase} {
		if err := os.Mkdir(filepath.Join(base, "plugins"), 0700); err != nil {
			t.Fatal(err)
		}
		dbFixture(t, filepath.Join(base, "plugins", "fixture_udf.so"), "")
	}
	config := dbFixture(t, filepath.Join(dir, "my.cnf"), "[mysqld]\ndatadir="+dir+"\nbasedir="+originalBase+"\nplugin_dir=plugins\n")
	override := dbFixture(t, filepath.Join(dir, "override.cnf"), "[mysqld]\nbasedir="+finalBase+"\n")
	items, statuses := dbCheckFixture(t, "MySQL", func(d *dbCheck) {
		d.mysqlFiles([]string{config, override}, nil, nil)
	})
	dbAssertState(t, statuses, filepath.Join(finalBase, "plugins"), SourceRead)
	if len(items) != 1 || items[0].Location != filepath.Join(finalBase, "plugins", "fixture_udf.so") {
		t.Fatalf("expected only the final plugin directory: %+v", items)
	}
}

func TestDBRedis(t *testing.T) {
	dir := t.TempDir()
	risky := dbFixture(t, filepath.Join(dir, "redis.conf"), `bind 127.0.0.1 ::
protected-mode no
requirepass ""
dir "/var/spool/cron"
dbfilename root
replicaof 192.0.2.1 6379
loadmodule "/dev/shm/redis plugin.so" `+dbFixtureSecret)
	acl := dbFixture(t, filepath.Join(dir, "users.acl"), "user default on >"+dbFixtureSecret+" ~* +@all\n")
	safe := dbFixture(t, filepath.Join(dir, "safe.conf"), "bind 0.0.0.0\naclfile users.acl\n")
	items, statuses := dbCheckFixture(t, "Redis", func(d *dbCheck) {
		d.redisFiles([]string{risky, safe})
	})
	dbAssertFindings(t, items, "疑似未授权暴露", "异常持久化目录", "异常快照文件名", "配置了上游复制", "可疑 MODULE")
	if len(items) != 5 {
		t.Fatalf("expected only findings from risky config, got %+v", items)
	}
	dbAssertState(t, statuses, acl, SourceRead)
}

func TestDBRedisModuleResponseFormats(t *testing.T) {
	for _, response := range []json.RawMessage{
		json.RawMessage(`["name","sample","path","/tmp/module.so","args",["ignored"]]`),
		json.RawMessage(`{"name":"sample","path":"/tmp/module.so","args":["ignored"]}`),
	} {
		if got := redisModuleInfo(response); got.Name != "sample" || got.Path != "/tmp/module.so" {
			t.Errorf("invalid module metadata for %s: %+v", response, got)
		}
	}
}

func TestDBRedisLegacyModuleList(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fixture client is a POSIX shell script")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	path := dbFixture(t, filepath.Join(dir, "redis-cli"), `#!/bin/sh
case "$*" in
*"--json MODULE LIST") printf "Unrecognized option or bad number of args for: '--json'\n" >&2; exit 1 ;;
*"--csv MODULE LIST") printf '"name","search","ver",10202,"name","fixture","ver",2,"path","/tmp/x.so","args",\n' ;;
*) exit 1 ;;
esac
`)
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	items, statuses := dbCheckFixture(t, "Redis", (*dbCheck).redisRuntime)
	dbAssertFindings(t, items, "已加载 MODULE", "可疑 MODULE")
	dbAssertState(t, statuses, "redis-cli: MODULE LIST", SourceRead)
	if modules, ok := redisModuleList("\n"); !ok || len(modules) != 0 {
		t.Fatalf("expected empty Redis CSV list, got %v %v", modules, ok)
	}
}

func TestDBRedisProtectedMode(t *testing.T) {
	for _, tc := range []struct {
		label, bind, protected string
		major                  int
		want                   string
	}{
		{"unbound-default", "", "yes", 6, ""},
		{"modern-explicit", "0.0.0.0", "yes", 7, ""},
		{"legacy-explicit", "0.0.0.0", "yes", 6, "疑似未授权暴露"},
		{"static-explicit", "0.0.0.0", "", 0, "监听全部地址（需核验 Redis 版本）"},
		{"disabled", "", "no", 7, "疑似未授权暴露"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			d := dbCheck{engine: "Redis"}
			d.redisSettings("test", redisDBConfig{bind: tc.bind, protected: tc.protected}, tc.major)
			if tc.want == "" {
				if len(d.items) != 0 {
					t.Fatalf("protected instance was flagged: %+v", d.items)
				}
			} else {
				dbAssertFindings(t, d.items, tc.want)
			}
		})
	}
}

func TestDBMSSQL(t *testing.T) {
	dir := t.TempDir()
	config := dbFixture(t, filepath.Join(dir, "mssql.conf"),
		"[network]\nipaddress=0.0.0.0\n[filelocation]\nerrorlogfile=ERRORLOG\n[sqlagent]\nenabled=true\n[other]\nenabled=false\n")
	text := "xp_cmdshell\r\nclr enabled\r\nsp_OACreate\r\nSQL Server Agent job step CmdExec\r\n" +
		strings.Repeat("Login failed for user "+dbFixtureSecret+"\r\n", dbAuthThreshold)
	binary := []byte{0xff, 0xfe}
	for _, unit := range utf16.Encode([]rune(text)) {
		binary = append(binary, byte(unit), byte(unit>>8))
	}
	log := dbFixture(t, filepath.Join(dir, "ERRORLOG"), string(binary))
	items, statuses := dbCheckFixture(t, "MSSQL", func(d *dbCheck) {
		d.mssqlFiles([]string{config}, nil)
	})
	dbAssertFindings(t, items, "监听全部地址", "启用 SQL Agent", "xp_cmdshell", "CLR 安全配置变动", "OLE Automation", "SQL Agent 高风险作业", "集中认证失败")
	dbAssertState(t, statuses, log, SourceRead)
}

func TestDBPostgres(t *testing.T) {
	dir := t.TempDir()
	config := dbFixture(t, filepath.Join(dir, "postgresql.conf"),
		"listen_addresses = '*'\nshared_preload_libraries = 'pg_stat_statements, unidentified'\narchive_command = 'sh /tmp/file'\nrestore_command = 'curl example.test'\nhba_file = 'custom_hba'\n")
	hba := dbFixture(t, filepath.Join(dir, "custom_hba"), "local all all trust\nhostssl \"db name\" all ::/0 trust\n")
	log := dbFixture(t, filepath.Join(dir, "server.log"), "COPY a\n TO PROGRAM omitted\n"+
		"LANGUAGE c\nlo_import(omitted)\nGRANT pg_execute_server_program TO test\n"+
		strings.Repeat("password authentication failed: "+dbFixtureSecret+"\n", dbAuthThreshold))
	items, statuses := dbCheckFixture(t, "PostgreSQL", func(d *dbCheck) {
		d.pgFiles([]string{config}, nil, []string{log})
	})
	dbAssertFindings(t, items, "监听全部地址", "异常预加载库", "异常 archive_command", "异常 restore_command",
		"pg_hba.conf 远程 trust", "pg_hba.conf 允许全部地址", "COPY … PROGRAM", "C 语言函数", "大对象文件访问", "涉及服务端程序执行角色", "集中认证失败")
	for _, path := range []string{config, hba, log} {
		dbAssertState(t, statuses, path, SourceRead)
	}
}

func TestDBPostgresAutoConfig(t *testing.T) {
	dataDir := t.TempDir()
	config := dbFixture(t, filepath.Join(t.TempDir(), "postgresql.conf"),
		"data_directory = '"+dataDir+"'\nlisten_addresses = 'localhost'\nshared_preload_libraries = 'unidentified'\n")
	auto := dbFixture(t, filepath.Join(dataDir, "postgresql.auto.conf"), "listen_addresses = '*'\nshared_preload_libraries = ''\n")
	items, statuses := dbCheckFixture(t, "PostgreSQL", func(d *dbCheck) {
		d.pgFiles([]string{config}, nil, nil)
	})
	dbAssertState(t, statuses, config, SourceRead)
	dbAssertState(t, statuses, auto, SourceRead)
	dbAssertFindings(t, items, "监听全部地址")
	if len(items) != 1 || items[0].Location != auto {
		t.Fatalf("automatic settings did not override the base file: %+v", items)
	}
}

func TestDBPostgresHBAIncludes(t *testing.T) {
	root, included := t.TempDir(), t.TempDir()
	hba := dbFixture(t, filepath.Join(root, "pg_hba.conf"), "include 'nested file.conf'\ninclude_if_exists absent.conf\ninclude_dir '"+included+"'\n")
	nested := dbFixture(t, filepath.Join(root, "nested file.conf"), "include pg_hba.conf\nhost all all 192.0.2.0/24 trust\n")
	dirRule := dbFixture(t, filepath.Join(included, "rules.conf"), "hostssl all all ::/0 scram-sha-256\n")
	dbFixture(t, filepath.Join(included, ".ignored.conf"), "host all all 0.0.0.0/0 trust\n")
	dbFixture(t, filepath.Join(included, "ignored.txt"), "host all all 0.0.0.0/0 trust\n")
	items, statuses := dbCheckFixture(t, "PostgreSQL", func(d *dbCheck) {
		d.pgFiles(nil, []string{hba}, nil)
	})
	dbAssertFindings(t, items, "pg_hba.conf 远程 trust", "pg_hba.conf 允许全部地址")
	if len(items) != 2 {
		t.Fatalf("duplicate or ignored file findings: %+v", items)
	}
	for _, path := range []string{hba, nested, included, dirRule} {
		dbAssertState(t, statuses, path, SourceRead)
	}
	dbAssertState(t, statuses, filepath.Join(root, "absent.conf"), SourceNotFound)
	dbAssertState(t, statuses, hba+" (pg_hba include)", SourceHitLimit)
}

func TestDBPostgresHBASymlinkUsesLogicalPath(t *testing.T) {
	template := dbFixture(t, filepath.Join(t.TempDir(), "template.conf"), "include rules.conf\n")
	leftDir, rightDir := t.TempDir(), t.TempDir()
	left, right := filepath.Join(leftDir, "pg_hba.conf"), filepath.Join(rightDir, "pg_hba.conf")
	for _, path := range []string{left, right} {
		if err := os.Symlink(template, path); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink creation unavailable: %v", err)
			}
			t.Fatal(err)
		}
	}
	leftRule := dbFixture(t, filepath.Join(leftDir, "rules.conf"), "local all all peer\n")
	rightRule := dbFixture(t, filepath.Join(rightDir, "rules.conf"), "host all all 192.0.2.0/24 trust\n")
	items, statuses := dbCheckFixture(t, "PostgreSQL", func(d *dbCheck) {
		d.pgFiles(nil, []string{left, right}, nil)
	})
	for _, path := range []string{left, right, leftRule, rightRule} {
		dbAssertState(t, statuses, path, SourceRead)
	}
	dbAssertFindings(t, items, "pg_hba.conf 远程 trust")
	if len(items) != 1 || items[0].Location != rightRule {
		t.Fatalf("unexpected findings from shared HBA template: %+v", items)
	}
}

func TestDBPostgresHBADefaultUsesConfigDir(t *testing.T) {
	configDir, dataDir := t.TempDir(), t.TempDir()
	config := dbFixture(t, filepath.Join(configDir, "postgresql.conf"), "data_directory = '"+dataDir+"'\n")
	actual := dbFixture(t, filepath.Join(configDir, "pg_hba.conf"), "local all all peer\n")
	unused := dbFixture(t, filepath.Join(dataDir, "pg_hba.conf"), "host all all 0.0.0.0/0 trust\n")
	items, statuses := dbCheckFixture(t, "PostgreSQL", func(d *dbCheck) {
		d.pgFiles([]string{config}, []string{unused}, nil)
	})
	dbAssertState(t, statuses, actual, SourceRead)
	for _, status := range statuses {
		if status.Source == unused {
			t.Fatalf("unused data-directory HBA copy was reported: %+v", status)
		}
	}
	if len(items) != 0 {
		t.Fatalf("unused HBA copy affected findings: %+v", items)
	}
}

func TestDBMongo(t *testing.T) {
	dir := t.TempDir()
	config := dbFixture(t, filepath.Join(dir, "mongod.conf"), "net:\n  bindIp: \"127.0.0.1,::\"\nsystemLog:\n  path: custom.log\n")
	safe := dbFixture(t, filepath.Join(dir, "safe.conf"), "net: { bindIpAll: true }\nsecurity: { authorization: enabled }\n")
	log := dbFixture(t, filepath.Join(dir, "custom.log"), "$where eval\nmapReduce\n{\"eval\":true}\n"+
		strings.Repeat("Failed to authenticate "+dbFixtureSecret+"\n", dbAuthThreshold))
	items, statuses := dbCheckFixture(t, "MongoDB", func(d *dbCheck) {
		d.mongoFiles([]string{config, safe}, nil)
	})
	dbAssertFindings(t, items, "疑似未授权暴露", "$where", "mapReduce", "服务端 JavaScript", "集中认证失败")
	if len(items) != 5 {
		t.Fatalf("expected no findings from secure config: %+v", items)
	}
	dbAssertState(t, statuses, log, SourceRead)
}

func TestDBOracle(t *testing.T) {
	dir := t.TempDir()
	listener := dbFixture(t, filepath.Join(dir, "listener.ora"), "ADMIN_RESTRICTIONS_LISTENER = OFF\nLOG_DIRECTORY_LISTENER = "+dir+"\n")
	sqlnet := dbFixture(t, filepath.Join(dir, "sqlnet.ora"), "SQLNET.AUTHENTICATION_SERVICES = (NTS)\n")
	log := dbFixture(t, filepath.Join(dir, "audit.aud"), "DBMS_SCHEDULER\nUTL_FILE\nUTL_HTTP\nJAVA SOURCE\nGRANT DBA\n"+
		strings.Repeat("ORA-01017 "+dbFixtureSecret+"\n", dbAuthThreshold))
	items, statuses := dbCheckFixture(t, "Oracle", func(d *dbCheck) {
		d.oracleFiles([]string{listener, sqlnet}, nil)
	})
	dbAssertFindings(t, items, "监听器管理限制未开启", "启用外部认证服务", "DBMS_SCHEDULER", "UTL_FILE", "UTL_HTTP", "Oracle JVM 操作", "GRANT DBA", "集中认证失败")
	dbAssertState(t, statuses, log, SourceRead)
}

func TestDBSourceLimitsAndEmpty(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	empty := dbFixture(t, filepath.Join(dir, "empty.log"), "")
	old := strings.Repeat("0", dbLogLimit+10)
	log := dbFixture(t, filepath.Join(dir, "capped.log"), "GRANT ALL\n"+old+"\nINTO OUTFILE\n")
	items, statuses := dbCheckFixture(t, "MySQL", func(d *dbCheck) {
		d.logs([]string{missing, empty, dir, log}, mysqlLogSignals, mysqlAuthFailure)
	})
	dbAssertFindings(t, items, "INTO OUTFILE")
	if len(items) != 1 {
		t.Fatalf("expected only the finding from the bounded tail, got %+v", items)
	}
	dbAssertState(t, statuses, missing, SourceNotFound)
	dbAssertState(t, statuses, empty, SourceRead)
	dbAssertState(t, statuses, dir, SourceNoPermission)
	dbAssertState(t, statuses, log, SourceHitLimit)
	if dbAuthBurst(strings.Repeat("Access denied for user test\n"+strings.Repeat("ok\n", dbAuthWindow), dbAuthThreshold), mysqlAuthFailure) {
		t.Fatal("isolated authentication failures were reported as a burst")
	}
}

func TestDBSQLServerUntrustedCert(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fixture client is a POSIX shell script")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	path := dbFixture(t, filepath.Join(dir, "sqlcmd"), `#!/bin/sh
case " $* " in
*" -C "*) exit 99 ;;
esac
printf 'Sqlcmd: SSL Provider: certificate verify failed:self-signed certificate %s\n' '`+dbFixtureSecret+`' >&2
exit 1
`)
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	items, statuses := dbCheckFixture(t, "MSSQL", (*dbCheck).mssqlRuntime)
	if len(items) != 0 || len(statuses) != 5 {
		t.Fatalf("unexpected collection result after TLS failure: %+v; %+v", items, statuses)
	}
	for _, s := range statuses {
		if s.Status != SourceNoPermission || !strings.Contains(s.Detail, "TLS 证书验证失败") {
			t.Fatalf("expected specific certificate failure status: %+v", s)
		}
	}
}

func TestMySQLRuntimeRequiresClientOnlyWhenAvailableOrServerDetected(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	server := filepath.Join(dir, "data")
	check := func(d *dbCheck) { d.mysqlRuntimeIfAvailable([]string{server}) }
	_, states := dbCheckFixture(t, "MySQL", check)
	if len(states) != 1 {
		t.Fatalf("expected one source for absent MySQL, got %+v", states)
	}
	dbAssertState(t, states, "mysql CLI", SourceNotFound)
	if err := os.Mkdir(server, 0700); err != nil {
		t.Fatal(err)
	}
	_, states = dbCheckFixture(t, "MySQL", check)
	dbAssertState(t, states, "mysql CLI: mysql.func", SourceMissingDep)
}

func TestDBRuntimeCLI(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fixture clients use POSIX shell scripts")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	_, states := dbCheckFixture(t, "MySQL", (*dbCheck).mysqlRuntime)
	dbAssertState(t, states, "mysql CLI: mysql.func", SourceMissingDep)
	clients := map[string]string{
		"mysql": `case "$*" in
*"mysql.func"*) printf '2\n' ;;
*"TRIGGERS"*) printf '%s\n' "${GUARDIAN_MYSQL_TEST_MARKERS:-0}" ;;
*"EVENTS"*)
  if [ "$GUARDIAN_MYSQL_TEST_MARKERS" = 1 ]; then
    printf '1\n'
  else
    printf 'ERROR Access denied for user ` + dbFixtureSecret + `\n' >&2; exit 1
  fi ;;
*) printf 'ERROR Access denied for user ` + dbFixtureSecret + `\n' >&2; exit 1 ;;
esac`,
		"redis-cli": `case "$*" in
*"CONFIG GET bind") printf 'bind\n0.0.0.0\n' ;;
*"CONFIG GET protected-mode") printf 'protected-mode\nno\n' ;;
*"CONFIG GET dir") printf 'dir\n/root/.ssh\n' ;;
*"CONFIG GET dbfilename") printf 'dbfilename\nauthorized_keys\n' ;;
*"CONFIG GET requirepass") printf 'requirepass\n` + dbFixtureSecret + `\n' ;;
*"INFO replication") printf 'role:slave\r\nmaster_host:192.0.2.1\r\n' ;;
*"MODULE LIST") printf '[["name","x","path","/tmp/sample.so","args",["` + dbFixtureSecret + `"]]]\n' ;;
esac`,
		"sqlcmd": "printf '1\\n'",
		"psql":   "printf '1\\n'",
	}
	for name, body := range clients {
		path := dbFixture(t, filepath.Join(dir, name), "#!/bin/sh\n"+body+"\n")
		if err := os.Chmod(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	mysql, states := dbCheckFixture(t, "MySQL", (*dbCheck).mysqlRuntime)
	dbAssertFindings(t, mysql, "mysql.func")
	if len(mysql) != 1 {
		t.Fatalf("expected one mysql metadata finding, got %+v", mysql)
	}
	dbAssertState(t, states, "mysql CLI: mysql.func", SourceRead)
	dbAssertState(t, states, "mysql CLI: information_schema.EVENTS", SourceNoPermission)
	dbAssertState(t, states, "mysql CLI: information_schema.TRIGGERS", SourceRead)
	t.Setenv("GUARDIAN_MYSQL_TEST_MARKERS", "1")
	mysql, states = dbCheckFixture(t, "MySQL", (*dbCheck).mysqlRuntime)
	dbAssertFindings(t, mysql, "information_schema.EVENTS", "information_schema.TRIGGERS")
	for _, source := range []string{"mysql CLI: information_schema.EVENTS", "mysql CLI: information_schema.TRIGGERS"} {
		dbAssertState(t, states, source, SourceRead)
		for _, item := range mysql {
			if item.Location == source && !strings.Contains(strings.Join(item.RiskReasons, ""), "命中高风险操作关键词") {
				t.Errorf("expected keyword evidence rather than a claim of execution: %+v", item)
			}
		}
	}
	redis, states := dbCheckFixture(t, "Redis", (*dbCheck).redisRuntime)
	dbAssertFindings(t, redis, "异常持久化目录", "异常快照文件名", "运行中实例存在上游复制", "可疑 MODULE")
	if len(redis) != 4 {
		t.Fatalf("the runtime password should suppress unauthenticated exposure: %+v", redis)
	}
	dbAssertState(t, states, "redis-cli: CONFIG GET requirepass", SourceRead)
	mssql, states := dbCheckFixture(t, "MSSQL", (*dbCheck).mssqlRuntime)
	dbAssertFindings(t, mssql, "xp_cmdshell", "CLR", "CLR Assemblies", "SQL Agent Jobs")
	dbAssertState(t, states, "sqlcmd: SQL Agent Jobs", SourceRead)
	pg, states := dbCheckFixture(t, "PostgreSQL", (*dbCheck).pgRuntime)
	dbAssertFindings(t, pg, "C 语言函数", "非标准扩展", "超级用户")
	dbAssertState(t, states, "psql: 超级用户", SourceRead)
}
