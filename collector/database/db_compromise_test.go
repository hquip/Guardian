package database

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"

	"guardian/collector/shared"
	"guardian/model"
)

const dbFixtureSecret = "fixture-private-password"

func dbFixture(t *testing.T, path, contents string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func dbCheckFixture(t *testing.T, name string, check func(*dbCheck)) ([]model.PersistenceItem, []model.SourceStatus) {
	t.Helper()
	tracker := model.NewSourceTracker()
	var items []model.PersistenceItem
	shared.WithSourceTracker(tracker, func() {
		d := dbCheck{src: shared.SourceFor(model.DimPersistence, Part), engine: name}
		check(&d)
		items = d.items
	})
	status := tracker.List()
	encoded, err := json.Marshal(struct {
		Items  []model.PersistenceItem
		Status []model.SourceStatus
	}{items, status})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), dbFixtureSecret) {
		t.Fatal("database collection exposed sensitive fixture data")
	}
	for _, s := range status {
		if !s.Valid() || s.Part != Part || s.Dimension != model.DimPersistence {
			t.Fatalf("incorrect source status: %+v", s)
		}
	}
	return items, status
}

func dbAssertFindings(t *testing.T, items []model.PersistenceItem, names ...string) {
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

func dbAssertState(t *testing.T, statuses []model.SourceStatus, name string, state model.SourceState) {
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
	dbFixture(t, filepath.Join(plugins, "authentication_fido_client.so"), "")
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
		dbAssertState(t, statuses, path, model.SourceRead)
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
		dbAssertState(t, statuses, pluginDir, model.SourceRead)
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
	dbAssertState(t, statuses, filepath.Join(finalBase, "plugins"), model.SourceRead)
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
	dbAssertState(t, statuses, acl, model.SourceRead)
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
	dbAssertState(t, statuses, "redis-cli: MODULE LIST", model.SourceRead)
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
	dbAssertState(t, statuses, log, model.SourceRead)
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
		dbAssertState(t, statuses, path, model.SourceRead)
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
	dbAssertState(t, statuses, config, model.SourceRead)
	dbAssertState(t, statuses, auto, model.SourceRead)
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
		dbAssertState(t, statuses, path, model.SourceRead)
	}
	dbAssertState(t, statuses, filepath.Join(root, "absent.conf"), model.SourceNotFound)
	dbAssertState(t, statuses, hba+" (pg_hba include)", model.SourceHitLimit)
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
		dbAssertState(t, statuses, path, model.SourceRead)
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
	dbAssertState(t, statuses, actual, model.SourceRead)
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
	dbAssertState(t, statuses, log, model.SourceRead)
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
	dbAssertState(t, statuses, log, model.SourceRead)
}

func TestDBOracleGrantDBA(t *testing.T) {
	for _, tc := range []struct {
		sql  string
		want bool
	}{
		{`GRANT DBA TO sample`, true},
		{`GRANT "DBA" TO sample`, true},
		{`GRANT CONNECT, DBA TO sample`, true},
		{`GRANT "OTHER ROLE", "DBA", RESOURCE TO sample`, true},
		{`GRANT CONNECT TO DBA`, false},
		{`GRANT DBA_HELPER, "DBA$" TO sample`, false},
		{`GRANT CONNECT TO sample; SELECT other, DBA FROM test`, false},
		{"", false},
	} {
		t.Run(tc.sql, func(t *testing.T) {
			var d dbCheck
			d.matchDBLog("audit", tc.sql, oracleLogSignals, nil)
			if tc.want {
				dbAssertFindings(t, d.items, "GRANT DBA")
			} else if len(d.items) != 0 {
				t.Fatalf("unexpected audit findings: %+v", d.items)
			}
		})
	}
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
	dbAssertState(t, statuses, missing, model.SourceNotFound)
	dbAssertState(t, statuses, empty, model.SourceRead)
	dbAssertState(t, statuses, dir, model.SourceNoPermission)
	dbAssertState(t, statuses, log, model.SourceHitLimit)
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
		if s.Status != model.SourceNoPermission || !strings.Contains(s.Detail, "TLS 证书验证失败") {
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
	dbAssertState(t, states, "mysql CLI", model.SourceNotFound)
	if err := os.Mkdir(server, 0700); err != nil {
		t.Fatal(err)
	}
	_, states = dbCheckFixture(t, "MySQL", check)
	dbAssertState(t, states, "mysql CLI: mysql.func", model.SourceMissingDep)
}

func TestDBSQLServerODBCUnavailable(t *testing.T) {
	dbCLIStub(t, "sqlcmd", `printf 'Sqlcmd: Error: Microsoft ODBC Driver for SQL Server\n'
message='Sqlcmd: Error: A network-related error occurred. Server is not found or not accessible.'
if [ "$GUARDIAN_ODBC_STDERR" = 1 ]; then printf '%s\n' "$message" >&2; else printf '%s\n' "$message"; fi
exit 1`)
	root := t.TempDir()
	instance := filepath.Join(root, "MSSQL16.SQLEXPRESS")
	if err := os.Mkdir(instance, 0700); err != nil {
		t.Fatal(err)
	}
	installPaths := []string{filepath.Join(root, "MSSQL*")}
	for _, stream := range []string{"stdout", "stderr"} {
		t.Run(stream, func(t *testing.T) {
			if stream == "stderr" {
				t.Setenv("GUARDIAN_ODBC_STDERR", "1")
			} else {
				t.Setenv("GUARDIAN_ODBC_STDERR", "0")
			}
			items, states := dbCheckFixture(t, "MSSQL", (*dbCheck).mssqlRuntime)
			if len(items) != 0 || len(states) != 5 {
				t.Fatalf("unexpected unavailable-instance result: %+v / %+v", items, states)
			}
			for _, state := range states {
				if state.Status != model.SourceNotFound {
					t.Errorf("connection failure misclassified: %+v", state)
				}
			}
			if got := (model.ScanResult{Sources: states}).IncompleteSources(); len(got) != 0 {
				t.Fatalf("absent instance counted as incomplete: %+v", got)
			}
			items, states = dbCheckFixture(t, "MSSQL", func(d *dbCheck) {
				d.mssqlInstalled = mssqlInstallationFound(installPaths)
				d.mssqlRuntime()
			})
			if len(items) != 0 || len(states) != 5 {
				t.Fatalf("unexpected installed-instance result: %+v / %+v", items, states)
			}
			for _, state := range states {
				if state.Status != model.SourceUnavailable || !strings.Contains(state.Detail, "无法连接默认实例") {
					t.Errorf("installed but unreachable SQL Server misclassified: %+v", state)
				}
			}
			res := model.ScanResult{Sources: states}
			if len(res.IncompleteSources()) != 5 || !strings.Contains(res.SourceHeadline(), "5 项不可用") {
				t.Fatalf("unreachable instance missing from coverage summary: %s", res.SourceHeadline())
			}
		})
	}
}

func TestDBSQLServerRegisteredOutsideProgramFiles(t *testing.T) {
	dbCLIStub(t, "sqlcmd", `printf 'Sqlcmd: Error: Server is not found or not accessible.\n' >&2; exit 1`)
	empty := t.TempDir()
	t.Setenv("ProgramFiles", empty)
	t.Setenv("ProgramW6432", empty)
	paths := dbEnvPaths("ProgramFiles", "Microsoft SQL Server/MSSQL*/MSSQL")
	original := mssqlRegistryInstalledFn
	t.Cleanup(func() { mssqlRegistryInstalledFn = original })
	for _, tc := range []struct {
		name       string
		registered bool
		want       model.SourceState
		incomplete int
	}{
		{"registered", true, model.SourceUnavailable, 5},
		{"not registered", false, model.SourceNotFound, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mssqlRegistryInstalledFn = func() bool { return tc.registered }
			items, states := dbCheckFixture(t, "MSSQL", func(d *dbCheck) {
				d.mssqlInstalled = mssqlInstallationFound(paths)
				d.mssqlRuntime()
			})
			if len(items) != 0 || len(states) != 5 {
				t.Fatalf("unexpected SQL Server results: %+v / %+v", items, states)
			}
			for _, state := range states {
				if state.Status != tc.want {
					t.Errorf("status = %+v, want %q", state, tc.want)
				}
			}
			if got := len((model.ScanResult{Sources: states}).IncompleteSources()); got != tc.incomplete {
				t.Errorf("incomplete sources = %d, want %d", got, tc.incomplete)
			}
		})
	}
}

func TestDBRuntimeCLI(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fixture clients use POSIX shell scripts")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	_, states := dbCheckFixture(t, "MySQL", (*dbCheck).mysqlRuntime)
	dbAssertState(t, states, "mysql CLI: mysql.func", model.SourceMissingDep)
	clients := map[string]string{
		"mysql": `case "$*" in
*"mysql.func"*) printf '636865636B\t636865636B2E736F\n' ;;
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
		"sqlcmd": `case "$*" in
*"sys.assemblies"*) printf 'A 6100 5800 UNSAFE\n' ;;
*"msdb.dbo.sysjobsteps"*) printf '4a00 5300 43006d0064004500780065006300 -\n' ;;
*) printf '1\n' ;;
esac`,
		"psql": `case "$*" in
*"pg_database"*) printf '706f737467726573\n' ;;
*"SELECT DISTINCT"*"pg_depend"*) exit 0 ;;
*"pg_proc"*) printf '7075626c69632e6578616d706c65\t\n' ;;
*"pg_extension"*) printf '6578616d706c65\n' ;;
*) printf '1\n' ;;
esac`,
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
	dbAssertState(t, states, "mysql CLI: mysql.func", model.SourceRead)
	dbAssertState(t, states, "mysql CLI: information_schema.EVENTS", model.SourceNoPermission)
	dbAssertState(t, states, "mysql CLI: information_schema.TRIGGERS", model.SourceRead)
	t.Setenv("GUARDIAN_MYSQL_TEST_MARKERS", "1")
	mysql, states = dbCheckFixture(t, "MySQL", (*dbCheck).mysqlRuntime)
	dbAssertFindings(t, mysql, "information_schema.EVENTS", "information_schema.TRIGGERS")
	for _, source := range []string{"mysql CLI: information_schema.EVENTS", "mysql CLI: information_schema.TRIGGERS"} {
		dbAssertState(t, states, source, model.SourceRead)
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
	dbAssertState(t, states, "redis-cli: CONFIG GET requirepass", model.SourceRead)
	mssql, states := dbCheckFixture(t, "MSSQL", (*dbCheck).mssqlRuntime)
	dbAssertFindings(t, mssql, "xp_cmdshell", "CLR", "CLR Assemblies", "SQL Agent Jobs")
	dbAssertState(t, states, "sqlcmd: SQL Agent Jobs", model.SourceRead)
	pg, states := dbCheckFixture(t, "PostgreSQL", (*dbCheck).pgRuntime)
	dbAssertFindings(t, pg, "C 语言函数", "非标准扩展", "超级用户")
	dbAssertState(t, states, "psql: 超级用户", model.SourceRead)
}

func dbCLIStub(t *testing.T, name, body string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fixture clients use POSIX shell scripts")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	path := dbFixture(t, filepath.Join(dir, name), "#!/bin/sh\n"+body+"\n")
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
}

func dbAssertEvidence(t *testing.T, items []model.PersistenceItem, source string, evidence ...string) {
	t.Helper()
	for _, item := range items {
		if item.Location != source {
			continue
		}
		reasons := strings.Join(item.RiskReasons, " ")
		matches := true
		for _, want := range evidence {
			matches = matches && strings.Contains(reasons, want)
		}
		if matches {
			return
		}
	}
	t.Errorf("missing evidence %v at %q: %+v", evidence, source, items)
}

func TestDBMySQLRuntimeInventory(t *testing.T) {
	dbCLIStub(t, "mysql", `case "$*" in
*"HEX(name), HEX(dl)"*"LIMIT 33") printf '6578616d706c65\t6578616d706c652e736f\n' ;;
*"information_schema.COLUMNS"*"account_locked"*) printf 'column\n' ;;
*"information_schema.TABLES"*"global_grants"*) printf '0\t0\t0\n' ;;
*"CONCAT(User, '@', Host)"*"NOT IN ('localhost','::1')"*"account_locked <> 'Y'"*"LIMIT 33") printf '6f70734025\tY\tN\tY\n77696c646361726440\tN\tY\tN\n' ;;
*"@@secure_file_priv"*"@@log_output")
  if [ "$GUARDIAN_DB_FILE_LOG" = 1 ]; then printf 'NULL\tFILE\n'; else printf '\tFILE,TABLE\n'; fi ;;
*"mysql.general_log"*"ORDER BY"*|*"mysql.slow_log"*"ORDER BY"*) exit 1 ;;
*"mysql.general_log LIMIT 200"*) printf '10\t1\t2\t3\t4\t5\t0\t0\t0\n' ;;
*"mysql.slow_log LIMIT 200"*)
  if [ "$GUARDIAN_DB_DENY" = 1 ]; then printf 'ERROR denied\n' >&2; exit 1; fi
  printf '0\t0\t0\t0\t0\t0\t0\t0\t0\n' ;;
*) printf '0\n' ;;
esac`)
	const settings = "mysql CLI: secure_file_priv / log_output"
	const general = "mysql CLI: mysql.general_log"
	const slow = "mysql CLI: mysql.slow_log"
	items, states := dbCheckFixture(t, "MySQL", (*dbCheck).mysqlRuntime)
	dbAssertEvidence(t, items, "mysql CLI: mysql.func", "example → example.so")
	dbAssertEvidence(t, items, "mysql CLI: mysql.user", "ops@%", "SUPER, GRANT")
	dbAssertEvidence(t, items, "mysql CLI: mysql.user", "wildcard@（FILE）")
	dbAssertFindings(t, items, "secure_file_priv 为空", "INTO OUTFILE", "INTO DUMPFILE", "CREATE FUNCTION … SONAME", "LOAD_FILE", "sys_eval/sys_exec")
	for _, source := range []string{settings, general, slow} {
		dbAssertState(t, states, source, model.SourceRead)
	}
	for _, item := range items {
		if item.Location == slow {
			t.Errorf("unexpected finding for empty slow log: %+v", item)
		}
	}
	t.Setenv("GUARDIAN_DB_DENY", "1")
	_, states = dbCheckFixture(t, "MySQL", (*dbCheck).mysqlRuntime)
	dbAssertState(t, states, slow, model.SourceNoPermission)
	t.Setenv("GUARDIAN_DB_FILE_LOG", "1")
	items, states = dbCheckFixture(t, "MySQL", (*dbCheck).mysqlRuntime)
	if len(items) != 3 {
		t.Errorf("NULL on MySQL with FILE-only logging should add no settings or log findings: %+v", items)
	}
	dbAssertState(t, states, settings, model.SourceRead)
	for _, status := range states {
		if status.Source == general || status.Source == slow {
			t.Errorf("unexpected query against a disabled table log: %+v", status)
		}
	}
}

func TestDBMySQLAccountLockMetadata(t *testing.T) {
	for _, tc := range []struct {
		response, want string
		state          model.SourceState
	}{
		{"column\n", "account_locked <> 'Y'", model.SourceRead},
		{"mariadb\n", "JSON_UNQUOTE(JSON_EXTRACT(g.Priv, '$.account_locked')) = 'true'", model.SourceRead},
		{"roles_only\n", "is_role <> 'Y'", model.SourceRead},
		{"unavailable\n", "", model.SourceRead},
		{"", "", model.SourceNoPermission},
	} {
		t.Run(strings.TrimSpace(tc.response), func(t *testing.T) {
			_, states := dbCheckFixture(t, "MySQL", func(d *dbCheck) {
				filter, ok := d.mysqlAccountLockFilter(func(_, sql string) (string, bool) {
					if !strings.Contains(sql, "COLUMN_NAME='account_locked'") || !strings.Contains(sql, "TABLE_NAME='global_priv'") {
						t.Fatalf("unexpected metadata query: %q", sql)
					}
					return tc.response, true
				})
				if ok != (tc.state == model.SourceRead) || !strings.Contains(filter, tc.want) || (tc.want == "" && filter != "") {
					t.Errorf("unexpected filter: %q (%t)", filter, ok)
				}
			})
			dbAssertState(t, states, "mysql CLI: account lock metadata", tc.state)
		})
	}
}

func TestDBRedisModuleIntegrity(t *testing.T) {
	dir := t.TempDir()
	content := "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00RedisModule_CreateCommand\x00popen\x00system.exec\x00"
	module := dbFixture(t, filepath.Join(dir, "sample module.so"), content)
	config := dbFixture(t, filepath.Join(dir, "redis.conf"), "loadmodule \"sample module.so\" "+dbFixtureSecret+"\ndir \""+dir+"\"\n")
	items, states := dbCheckFixture(t, "Redis", func(d *dbCheck) {
		d.redisFiles([]string{config})
	})
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(content)))
	dbAssertEvidence(t, items, config, hash, "ELF", "RedisModule_CreateCommand", "popen", "system.exec")
	dbAssertState(t, states, module, model.SourceRead)
	t.Run("runtime", func(t *testing.T) {
		response, err := json.Marshal([]redisModuleMetadata{{Name: "sample", Path: filepath.ToSlash(module)}})
		if err != nil {
			t.Fatal(err)
		}
		dbCLIStub(t, "redis-cli", "case \"$*\" in *\"MODULE LIST\") printf '%s\\n' '"+string(response)+"';; *) exit 1;; esac")
		items, states := dbCheckFixture(t, "Redis", (*dbCheck).redisRuntime)
		dbAssertEvidence(t, items, "redis-cli: MODULE LIST", hash, "popen")
		dbAssertState(t, states, "redis-cli: MODULE LIST", model.SourceRead)
	})
}

func TestDBRedisRelativeModulePath(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	module := dbFixture(t, filepath.Join(dir, "test.so"), "")
	config := dbFixture(t, filepath.Join(dir, "redis.conf"), "loadmodule ../test.so\ndir data\n")
	fallback := dbFixture(t, filepath.Join(data, "fallback.conf"), "loadmodule ../test.so\n")
	items, states := dbCheckFixture(t, "Redis", func(d *dbCheck) {
		d.redisFiles([]string{config, fallback})
	})
	hash := fmt.Sprintf("%x", sha256.Sum256(nil))
	dbAssertState(t, states, module, model.SourceRead)
	dbAssertEvidence(t, items, config, module, hash)
	dbAssertEvidence(t, items, fallback, module, hash)
}

func TestDBLibraryBoundaries(t *testing.T) {
	dir := t.TempDir()
	empty := dbFixture(t, filepath.Join(dir, "empty.so"), "")
	large := dbFixture(t, filepath.Join(dir, "large.so"), "")
	if err := os.Truncate(large, dbLibraryLimit+1); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.so")
	pe := make([]byte, 100)
	copy(pe, "MZ")
	pe[60] = 64
	copy(pe[64:], "PE\x00\x00")
	windowsLib := dbFixture(t, filepath.Join(dir, "windows.dll"), string(pe))
	items, states := dbCheckFixture(t, "Redis", func(d *dbCheck) {
		for _, path := range []string{empty, large, missing, windowsLib} {
			d.redisModule(path, path, "")
		}
	})
	dbAssertState(t, states, empty, model.SourceRead)
	dbAssertState(t, states, large, model.SourceHitLimit)
	dbAssertState(t, states, missing, model.SourceNotFound)
	dbAssertEvidence(t, items, empty, "无有效 ELF/PE 标识", fmt.Sprintf("%x", sha256.Sum256(nil)))
	dbAssertEvidence(t, items, windowsLib, "格式：PE", fmt.Sprintf("%x", sha256.Sum256(pe)))
}

func TestDBMSSQLAgentJobs(t *testing.T) {
	jobRow := func(job, step, subsystem, command string) string {
		encode := func(value string) string {
			var hex strings.Builder
			for _, unit := range utf16.Encode([]rune(value)) {
				fmt.Fprintf(&hex, "%02x%02x", byte(unit), byte(unit>>8))
			}
			return hex.String()
		}
		if command == "" {
			command = "-"
		} else {
			command = encode(command)
		}
		return strings.Join([]string{encode(job), encode(step), encode(subsystem), command}, " ") + "\n"
	}
	dbCLIStub(t, "sqlcmd", `case "$*" in
*"SELECT TOP (33)"*"DATALENGTH(s.command) BETWEEN 2 AND 1024"*"msdb.dbo.sysjobs"*) printf '%s' "$GUARDIAN_JOB_ROWS" ;;
*) exit 1 ;;
esac`)
	const source = "sqlcmd: SQL Agent Jobs"
	for _, tc := range []struct {
		name, rows, evidence string
		want                 model.SourceState
	}{
		{"built-in", jobRow(mssqlPolicyJob, mssqlPolicyStep, "PowerShell",
			"\r\n  "+strings.ReplaceAll(strings.ToUpper(mssqlPolicyCommand), "\n", "\r\n\t")+"\r\n"), "", model.SourceRead},
		{"modified command", jobRow(mssqlPolicyJob, mssqlPolicyStep, "PowerShell", mssqlPolicyCommand+"; Write-Output "+dbFixtureSecret),
			mssqlPolicyJob + " / " + mssqlPolicyStep + " (PowerShell)", model.SourceRead},
		{"different step", jobRow(mssqlPolicyJob, "Custom step", "PowerShell", mssqlPolicyCommand),
			mssqlPolicyJob + " / Custom step (PowerShell)", model.SourceRead},
		{"different subsystem", jobRow(mssqlPolicyJob, mssqlPolicyStep, "CmdExec", mssqlPolicyCommand),
			mssqlPolicyJob + " / " + mssqlPolicyStep + " (CmdExec)", model.SourceRead},
		{"oversized command", jobRow(mssqlPolicyJob, mssqlPolicyStep, "PowerShell", ""),
			mssqlPolicyJob + " / " + mssqlPolicyStep + " (PowerShell)", model.SourceRead},
		{"custom job", jobRow("排查作业", "Test step", "CmdExec", ""), "排查作业 / Test step (CmdExec)", model.SourceRead},
		{"empty", "", "", model.SourceRead},
		{"malformed", "invalid\n", "", model.SourceNoPermission},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GUARDIAN_JOB_ROWS", tc.rows)
			items, states := dbCheckFixture(t, "MSSQL", (*dbCheck).mssqlJobs)
			dbAssertState(t, states, source, tc.want)
			if tc.evidence == "" {
				if len(items) != 0 {
					t.Fatalf("unexpected SQL Agent findings: %+v", items)
				}
				return
			}
			dbAssertEvidence(t, items, source, tc.evidence)
			if len(items) != 1 || items[0].RiskScore != 60 {
				t.Fatalf("unexpected SQL Agent finding: %+v", items)
			}
		})
	}
}

func TestDBMSSQLCrossDatabaseAssemblies(t *testing.T) {
	dbCLIStub(t, "sqlcmd", `case "$*" in
*"@limit int = 33"*"DECLARE @results TABLE"*"sys.databases WHERE state = 0"*"WHILE @@FETCH_STATUS = 0"*\
"SELECT TOP (@limit) permission_set, @db, name, permission_set_desc"*"QUOTENAME(@db)"*\
"permission_set IN (1,2,3) ORDER BY permission_set DESC, name"*"INSERT INTO @results"*\
"FROM @results ORDER BY permission_set DESC, db, name"*)
  if [ "$GUARDIAN_DB_EMPTY" = 1 ]; then exit 0; fi
  if [ "$GUARDIAN_DB_OVER_BUDGET" = 1 ]; then
    printf 'A 7a00 5800 UNSAFE_ACCESS\n'
    i=0
    while [ "$i" -lt 32 ]; do
      printf 'A 6100 5700 SAFE_ACCESS\n'
      i=$((i+1))
    done
    exit 0
  fi
  printf 'E 6200\nA 6300 5900 UNSAFE\nA 6400 5a00 UNSAFE_ACCESS\nA 6100 5800 EXTERNAL_ACCESS\nA 6400 5600 SAFE\nA 6400 5700 SAFE_ACCESS\n';;
*) exit 1;;
esac`)
	const source = "sqlcmd: CLR Assemblies"
	items, states := dbCheckFixture(t, "MSSQL", (*dbCheck).mssqlAssemblies)
	dbAssertState(t, states, source, model.SourceRead)
	dbAssertState(t, states, source+": b", model.SourceNoPermission)
	dbAssertEvidence(t, items, source, "a.X (EXTERNAL_ACCESS)")
	dbAssertEvidence(t, items, source, "c.Y (UNSAFE)")
	dbAssertEvidence(t, items, source, "d.Z (UNSAFE_ACCESS)")
	dbAssertEvidence(t, items, source, "d.W (SAFE_ACCESS)")
	dbAssertEvidence(t, items, source, "d.V (SAFE)")
	for _, item := range items {
		score := 60
		if strings.Contains(strings.Join(item.RiskReasons, " "), "(SAFE") {
			score = 35
		}
		if item.RiskScore != score {
			t.Errorf("unexpected CLR finding score: %+v", item)
		}
	}
	t.Setenv("GUARDIAN_DB_OVER_BUDGET", "1")
	items, states = dbCheckFixture(t, "MSSQL", (*dbCheck).mssqlAssemblies)
	dbAssertState(t, states, source, model.SourceHitLimit)
	dbAssertEvidence(t, items, source, "z.X (UNSAFE_ACCESS)")
	if len(items) != dbInventoryLimit {
		t.Fatalf("expected %d bounded assembly findings, got %d", dbInventoryLimit, len(items))
	}
	t.Setenv("GUARDIAN_DB_EMPTY", "1")
	items, states = dbCheckFixture(t, "MSSQL", (*dbCheck).mssqlAssemblies)
	dbAssertState(t, states, source, model.SourceRead)
	if len(items) != 0 {
		t.Errorf("unexpected assembly findings in empty catalog: %+v", items)
	}
}

func TestDBPostgresCrossDatabaseInventory(t *testing.T) {
	dir := t.TempDir()
	binary := "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00execve\x00"
	library := dbFixture(t, filepath.Join(dir, "example.so"), binary)
	config := dbFixture(t, filepath.Join(dir, "postgresql.conf"), "shared_preload_libraries = '"+filepath.ToSlash(library)+"'\n")
	database := `a'\ b=postgresql://example.test`
	argument := `dbname='a\'\\ b=postgresql://example.test'`
	rows := fmt.Sprintf("%x\n%x\n%x\n", "empty", database, "abc")
	for i := 3; i <= dbInventoryLimit; i++ {
		rows += fmt.Sprintf("%x\n", fmt.Sprintf("database-%d", i))
	}
	script := fmt.Sprintf(`case "$*" in
*"pg_database"*"LIMIT 33") printf '%%s' '%s' ;;
*"pg_roles"*) printf '0\n' ;;
*"PKGLIBDIR"*) printf '%x\n' ;;
*) found=0
   for arg in "$@"; do
      if [ "$arg" = "%s" ]; then found=1; fi
   done
   case "$*" in
   *"dbname='empty'"*) exit 0 ;;
   *"dbname='abc'"*) exit 1 ;;
   *"SELECT DISTINCT"*"pg_depend"*) exit 0 ;;
   *"pg_proc"* ) [ "$found" = 1 ] && printf '7075626c69632e66\t246c69626469722f6578616d706c65\n' ;;
   *"pg_extension"* ) [ "$found" = 1 ] && printf '657874\n' ;;
   *) exit 1;;
   esac ;;
esac`, rows, dir, strings.ReplaceAll(argument, `\`, `\\`))
	dbCLIStub(t, "psql", script)
	items, states := dbCheckFixture(t, "PostgreSQL", func(d *dbCheck) {
		d.pgFiles([]string{config}, nil, nil)
		d.pgRuntime()
	})
	source := "psql: db:" + database
	dbAssertState(t, states, "psql: pg_database", model.SourceHitLimit)
	dbAssertState(t, states, "psql: PKGLIBDIR", model.SourceRead)
	dbAssertState(t, states, "psql: db:empty / C 语言函数", model.SourceRead)
	dbAssertState(t, states, "psql: db:abc / 非标准扩展", model.SourceNoPermission)
	dbAssertState(t, states, library, model.SourceRead)
	dbAssertEvidence(t, items, source+" / 非标准扩展", database+":ext")
	dbAssertEvidence(t, items, source+" / C 语言函数", database+":public.f", "$libdir/example")
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(binary)))
	dbAssertEvidence(t, items, source+" / C 语言函数", hash, "execve")
	dbAssertEvidence(t, items, config, hash, "execve")
}

func TestDBPostgresVersionedLibrary(t *testing.T) {
	dir := t.TempDir()
	ext := ".so"
	if runtime.GOOS == "windows" {
		ext = ".dll"
	}
	versioned := dbFixture(t, filepath.Join(dir, "test-2.14.2"+ext), "")
	dylib := dbFixture(t, filepath.Join(dir, "test.dylib"), "")
	items, states := dbCheckFixture(t, "PostgreSQL", func(d *dbCheck) {
		d.pgLibrary("versioned", "$libdir/test-2.14.2", dir, "C 语言函数库")
		d.pgLibrary("explicit", dylib, "", "C 语言函数库")
	})
	for source, path := range map[string]string{"versioned": versioned, "explicit": dylib} {
		dbAssertState(t, states, path, model.SourceRead)
		dbAssertEvidence(t, items, source, path, "SHA256=")
	}
}

func TestDBPostgresKnownExtensionLibraries(t *testing.T) {
	dir := t.TempDir()
	elf := "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
	stock := dbFixture(t, filepath.Join(dir, "stock.so"), elf+"cannot assign to system column\x00")
	changed := dbFixture(t, filepath.Join(dir, "changed.so"), elf+"\x00popen\x00")
	tampered := dbFixture(t, filepath.Join(dir, "tampered.so"), elf)
	outside := dbFixture(t, filepath.Join(t.TempDir(), "outside.so"), elf)
	missing := filepath.Join(dir, "missing.so")
	rows := fmt.Sprintf("%x\t%x\n%x\t%x\n%x\t%x\n%x\t%x\n%x\t%x\n", "hstore", stock, "hstore", changed, "hstore", outside, "hstore", missing, "plpgsql", tampered)
	dbCLIStub(t, "psql", fmt.Sprintf(`case "$*" in
*"pg_database"*) printf '706f737467726573\n' ;;
*"SELECT DISTINCT"*"pg_depend"*) printf '%%s' '%s' ;;
*"PKGLIBDIR"*) printf '%x\n' ;;
*"pg_roles"*) printf '0\n' ;;
*) exit 0 ;;
esac`, rows, dir))
	items, states := dbCheckFixture(t, "PostgreSQL", func(d *dbCheck) {
		d.verify = func(path string, _ model.SourceScope) shared.PkgFileStatus {
			switch path {
			case stock:
				return shared.PkgVerified
			case tampered:
				return shared.PkgModified
			default:
				return shared.PkgUnknown
			}
		}
		d.pgRuntime()
	})
	const source = "psql: db:postgres / 扩展库文件"
	dbAssertState(t, states, source, model.SourceRead)
	dbAssertState(t, states, stock, model.SourceRead)
	dbAssertState(t, states, missing, model.SourceNotFound)
	dbAssertEvidence(t, items, source, changed, "popen", "SHA256=")
	dbAssertEvidence(t, items, source, outside, "PKGLIBDIR")
	dbAssertEvidence(t, items, source, missing, "未找到")
	dbAssertEvidence(t, items, source, tampered, "与软件包校验和不符", "SHA256=")
	if len(items) != 4 {
		t.Fatalf("clean stock library must not produce findings: %+v", items)
	}
}

func TestDBRedisModulePackageEvidence(t *testing.T) {
	elf := "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00RedisModule_CreateCommand\x00"
	path := dbFixture(t, filepath.Join(t.TempDir(), "module.so"), elf)
	for _, pkg := range []shared.PkgFileStatus{shared.PkgVerified, shared.PkgUnowned, shared.PkgModified, shared.PkgUnknown} {
		items, _ := dbCheckFixture(t, "Redis", func(d *dbCheck) {
			d.verify = func(string, model.SourceScope) shared.PkgFileStatus { return pkg }
			if got := d.inspectLibrary(path, true); got.suspicious != pkg.Suspicious() {
				t.Fatalf("package status %v: unexpected library evidence %+v", pkg, got)
			}
			d.redisModule("fixture", path, "")
		})
		if len(items) != 1 || (items[0].RiskScore >= 65) != (pkg.Suspicious() || dbSuspiciousLibraryPath(path)) {
			t.Fatalf("package status %v: %+v", pkg, items)
		}
		dbAssertEvidence(t, items, "fixture", pkg.Detail(), "SHA256=")
	}
}

func TestDBRedisMappedLibraryEvidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "older redis module.so")
	for _, tc := range []struct {
		mapping string
		want    string
	}{
		{"001-002 r-xp 000 00:00 1 " + path, path},
		{"001-002 r-xp 000 00:00 1 " + path + " (deleted)", path},
		{"001-002 r--p 000 00:00 1 " + path, ""},
		{"001-002 r-xp 000 00:00 1 [heap]", ""},
		{"", ""},
	} {
		if got := redisMappedLibrary(tc.mapping); got != tc.want {
			t.Errorf("%q: got %q, want %q", tc.mapping, got, tc.want)
		}
	}
	if redisModuleELF([]byte("RedisModule_OnLoad\x00")) {
		t.Error("symbol-like text alone must not identify a loaded Redis module")
	}
	if runtime.GOOS == "linux" {
		proc := t.TempDir()
		_, states := dbCheckFixture(t, "Redis", func(d *dbCheck) {
			if got := d.redisMappedModules(proc, 5, "fixture"); got != 0 {
				t.Fatalf("unexpected mapped modules: %d", got)
			}
		})
		dbAssertState(t, states, filepath.Join(proc, "5", "maps"), model.SourceNotFound)
	}
}

func TestDBPostgresRuntimePreloadPackageEvidence(t *testing.T) {
	dir := t.TempDir()
	path := pgLibraryPath("pg_stat_statements", dir)
	dbFixture(t, path, "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00")
	dbCLIStub(t, "psql", fmt.Sprintf(`case "$*" in
*"current_setting('shared_preload_libraries')"*) printf '%x\n' ;;
*"SHOW dynamic_library_path"*) printf '%%s\n' '$libdir' ;;
*"PKGLIBDIR"*) printf '%x\n' ;;
*"pg_roles"*) printf '0\n' ;;
*) exit 0 ;;
esac`, "pg_stat_statements", dir))
	const source = "psql: shared_preload_libraries"
	items, states := dbCheckFixture(t, "PostgreSQL", func(d *dbCheck) {
		d.verify = func(got string, _ model.SourceScope) shared.PkgFileStatus {
			if got != path {
				t.Fatalf("unexpected library %s", got)
			}
			return shared.PkgModified
		}
		d.pgRuntime()
	})
	dbAssertState(t, states, source, model.SourceRead)
	dbAssertFindings(t, items, "预加载库完整性异常")
	dbAssertEvidence(t, items, source, path, "与软件包校验和不符", "SHA256=")
}

func TestDBPostgresDynamicPreloadSearch(t *testing.T) {
	dir := t.TempDir()
	pkg := filepath.Join(dir, "pkg")
	extra := filepath.Join(dir, "extra")
	for _, path := range []string{pkg, extra} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	const library = "pg_stat_statements"
	const elf = "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
	stock := dbFixture(t, pgLibraryPath(library, pkg), elf)
	external := dbFixture(t, pgLibraryPath(library, extra), elf)
	pathList := strings.Join([]string{filepath.Join(dir, "missing"), extra, "$libdir"}, string(os.PathListSeparator))
	verify := func(path string, _ model.SourceScope) shared.PkgFileStatus {
		if path == external || path == stock {
			return shared.PkgVerified
		}
		t.Fatalf("unexpected library %q", path)
		return shared.PkgUnknown
	}
	config := dbFixture(t, filepath.Join(dir, "postgresql.conf"), "shared_preload_libraries = '"+library+"'\ndynamic_library_path = '"+pathList+"'\n")
	items, _ := dbCheckFixture(t, "PostgreSQL", func(d *dbCheck) {
		d.verify = func(path string, _ model.SourceScope) shared.PkgFileStatus {
			if path != external {
				t.Fatalf("config selected %q instead of %q", path, external)
			}
			return shared.PkgModified
		}
		d.pgFiles([]string{config}, nil, nil)
	})
	dbAssertEvidence(t, items, config, external, "SHA256=")

	dbCLIStub(t, "psql", fmt.Sprintf(`case "$*" in
*"current_setting('shared_preload_libraries')"*) printf '%x\n' ;;
*"SHOW dynamic_library_path"*) printf '%%s\n' '%s' ;;
*"PKGLIBDIR"*) printf '%x\n' ;;
*"pg_roles"*) printf '0\n' ;;
*) exit 0 ;;
esac`, library, pathList, pkg))
	items, states := dbCheckFixture(t, "PostgreSQL", func(d *dbCheck) {
		d.verify = verify
		d.pgRuntime()
	})
	dbAssertState(t, states, "psql: dynamic_library_path", model.SourceRead)
	dbAssertFindings(t, items, "预加载库完整性异常")
	dbAssertEvidence(t, items, "psql: shared_preload_libraries", external, "库路径位于 PKGLIBDIR 外")

	items, states = dbCheckFixture(t, "PostgreSQL", func(d *dbCheck) {
		d.pgPreloadLibrary("fixture", library, pkg, "", "")
	})
	if len(items) != 0 {
		t.Fatalf("an empty search path selected a library: %+v", items)
	}
	dbAssertState(t, states, "PostgreSQL 库路径: "+library, model.SourceNoPermission)
}

func TestDBMySQLEffectivePrivileges(t *testing.T) {
	dbCLIStub(t, "mysql", `case "$*" in
*"information_schema.COLUMNS"*) printf 'column\n' ;;
*"information_schema.TABLES"*"global_grants"*) printf '1\t1\t0\n' ;;
*"WITH RECURSIVE"*"mysql.global_grants"*"mysql.role_edges"*"NOT IN ('localhost','::1')"*"account_locked <> 'Y'"*)
    if [ "$GUARDIAN_TEST_DB_DENIED" = 1 ]; then exit 1; fi
    if [ "$GUARDIAN_TEST_DB_EMPTY" = 1 ]; then exit 0; fi
    printf '6469726563744025\tSYSTEM_USER\tdirect\n6e657374656440\tFILE\trole\n' ;;
*"information_schema.EVENTS"*|*"information_schema.TRIGGERS"*) printf '0\n' ;;
*"@@secure_file_priv"*) printf 'NULL\tFILE\n' ;;
*) exit 0 ;;
esac`)
	const source = "mysql CLI: dynamic and role privileges"
	items, states := dbCheckFixture(t, "MySQL", (*dbCheck).mysqlRuntime)
	dbAssertState(t, states, source, model.SourceRead)
	dbAssertEvidence(t, items, source, "direct@%", "SYSTEM_USER")
	dbAssertEvidence(t, items, source, "nested@（", "角色", "FILE")
	t.Setenv("GUARDIAN_TEST_DB_EMPTY", "1")
	items, states = dbCheckFixture(t, "MySQL", (*dbCheck).mysqlRuntime)
	dbAssertState(t, states, source, model.SourceRead)
	if len(items) != 0 {
		t.Fatalf("expected no privilege findings: %+v", items)
	}
	t.Setenv("GUARDIAN_TEST_DB_DENIED", "1")
	_, states = dbCheckFixture(t, "MySQL", (*dbCheck).mysqlRuntime)
	dbAssertState(t, states, source, model.SourceNoPermission)
}

func TestDBMySQLJournal(t *testing.T) {
	dbCLIStub(t, "journalctl", `case "$*" in
*"mysql.service"*"mysqld.service"*"mariadb.service"*"--no-pager -n 500 -o cat") ;;
*) exit 1 ;;
esac
case "$GUARDIAN_TEST_JOURNAL" in
denied) printf 'No journal files were opened due to insufficient permissions.\n' >&2 ;;
empty) ;;
oversized) printf 'INTO OUTFILE\n%0*d\nINTO DUMPFILE\n' `+strconv.Itoa(dbCLILimit)+` 0 ;;
*) printf '%s' '`+strings.Repeat("Access denied for user "+dbFixtureSecret+"\n", dbAuthThreshold)+`INTO OUTFILE
' ;;
esac`)
	const source = "journalctl: mysql / mysqld / mariadb"
	items, states := dbCheckFixture(t, "MySQL", (*dbCheck).mysqlJournal)
	dbAssertState(t, states, source, model.SourceRead)
	dbAssertFindings(t, items, "INTO OUTFILE", "集中认证失败")
	t.Setenv("GUARDIAN_TEST_JOURNAL", "oversized")
	items, states = dbCheckFixture(t, "MySQL", (*dbCheck).mysqlJournal)
	dbAssertState(t, states, source, model.SourceHitLimit)
	dbAssertFindings(t, items, "INTO OUTFILE")
	if len(items) != 1 {
		t.Fatalf("only captured journal content should be scanned: %+v", items)
	}
	t.Setenv("GUARDIAN_TEST_JOURNAL", "empty")
	items, states = dbCheckFixture(t, "MySQL", (*dbCheck).mysqlJournal)
	dbAssertState(t, states, source, model.SourceRead)
	if len(items) != 0 {
		t.Fatalf("empty journal produced findings: %+v", items)
	}
	t.Setenv("GUARDIAN_TEST_JOURNAL", "denied")
	_, states = dbCheckFixture(t, "MySQL", (*dbCheck).mysqlJournal)
	dbAssertState(t, states, source, model.SourceNoPermission)
	t.Setenv("PATH", t.TempDir())
	_, states = dbCheckFixture(t, "MySQL", (*dbCheck).mysqlJournal)
	dbAssertState(t, states, source, model.SourceMissingDep)
}

func TestDBMySQLErrorLog(t *testing.T) {
	dbCLIStub(t, "mysql", `case "$*" in
*"LOWER(DATA) LIKE '%access denied for user%'"*"performance_schema.error_log ORDER BY LOGGED DESC LIMIT 200"*)
  case "$GUARDIAN_ERROR_LOG" in
  missing) printf 'ERROR 1146 (42S02): Table does not exist\n' >&2; exit 1 ;;
  denied) printf 'ERROR 1142 (42000): SELECT denied %s\n' '`+dbFixtureSecret+`' >&2; exit 1 ;;
  malformed) printf '1\t2\t0\t0\t0\t0\t0\t0\t0\t0\n' ;;
  empty) printf '0\t0\t0\t0\t0\t0\t0\t0\t0\t0\n' ;;
  *) printf '200\t10\t1\t0\t0\t0\t0\t0\t0\t0\n' ;;
  esac ;;
*"@@secure_file_priv"*) printf 'NULL\tFILE\n' ;;
*"information_schema.COLUMNS"*) printf 'column\n' ;;
*"information_schema.TABLES"*) printf '0\t0\t0\n' ;;
*"information_schema.EVENTS"*|*"information_schema.TRIGGERS"*) printf '0\n' ;;
esac`)
	for _, tc := range []struct {
		mode string
		want model.SourceState
	}{
		{"found", model.SourceRead}, {"empty", model.SourceRead}, {"missing", model.SourceNotFound},
		{"denied", model.SourceNoPermission}, {"malformed", model.SourceNoPermission},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Setenv("GUARDIAN_ERROR_LOG", tc.mode)
			items, statuses := dbCheckFixture(t, "MySQL", (*dbCheck).mysqlRuntime)
			dbAssertState(t, statuses, mysqlErrorLogSource, tc.want)
			if tc.mode == "found" {
				dbAssertFindings(t, items, "集中认证失败", "INTO OUTFILE")
			} else if len(items) != 0 {
				t.Fatalf("unexpected findings: %+v", items)
			}
		})
	}
}

func TestDBPostgresHBALoopbackTrust(t *testing.T) {
	for _, tc := range []struct {
		address string
		remote  bool
	}{
		{"127.0.0.1/32", false}, {"127.0.0.0/8", false}, {"127.12.5.1 255.0.0.0", false},
		{"::1/128", false}, {"::1 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false},
		{"localhost", true}, {`"localhost"`, true},
		{"127.0.0.1/7", true}, {"127.1.2.3 254.0.0.0", true}, {"::1/127", true},
		{"all", true}, {"0.0.0.0/0", true}, {"::/0", true}, {"192.0.2.0/24", true}, {"10.0.0.0/8", true},
	} {
		t.Run(tc.address, func(t *testing.T) {
			var d dbCheck
			d.pgHBA("pg_hba.conf", "hostssl all all "+tc.address+" trust", nil)
			if tc.remote {
				dbAssertFindings(t, d.items, "pg_hba.conf 远程 trust")
				if d.items[0].RiskScore != 70 {
					t.Fatalf("unexpected remote trust risk: %+v", d.items)
				}
			} else if len(d.items) != 0 {
				t.Fatalf("loopback trust flagged: %+v", d.items)
			}
		})
	}
}

func TestDBSQLServerClientPaths(t *testing.T) {
	if got := mssqlAddress("windows"); got != "lpc:." {
		t.Errorf("unexpected Windows SQL Server address: %s", got)
	}
	if got := mssqlAddress("linux"); got != "tcp:127.0.0.1" {
		t.Errorf("unexpected Linux SQL Server address: %s", got)
	}
	if got := strings.Join(mssqlClients("linux"), " "); got != "sqlcmd /opt/mssql-tools18/bin/sqlcmd /opt/mssql-tools/bin/sqlcmd" {
		t.Errorf("unexpected Linux search order: %s", got)
	}
	if got := strings.Join(mssqlClients("windows"), " "); got != "sqlcmd" {
		t.Errorf("unexpected Windows search order: %s", got)
	}
	dbCLIStub(t, "sqlcmd", "printf '1\\n'")
	blank := filepath.Join(t.TempDir(), "missing-sqlcmd")
	items, states := dbCheckFixture(t, "MSSQL", func(d *dbCheck) {
		if output, ok := d.cli("sqlcmd: test", []string{blank, "sqlcmd"}, nil, nil); !ok || output != "1\n" {
			t.Errorf("missing absolute client prevented fallback: %q / %v", output, ok)
		}
	})
	if len(items) != 0 || len(states) != 0 {
		t.Fatalf("successful lookup produced findings or coverage gaps: %+v / %+v", items, states)
	}
}

func TestDBOracleUnifiedAudit(t *testing.T) {
	for _, name := range []string{"ORACLE_HOME", "ORACLE_BASE", "TNS_ADMIN"} {
		t.Setenv(name, "")
	}
	const source = "sqlplus CLI: UNIFIED_AUDIT_TRAIL"
	home := t.TempDir()
	t.Setenv("PATH", t.TempDir())
	check := func(d *dbCheck) { d.oracleRuntimeIfAvailable(nil) }
	_, states := dbCheckFixture(t, "Oracle", check)
	dbAssertState(t, states, "sqlplus CLI", model.SourceNotFound)
	t.Setenv("ORACLE_HOME", home)
	_, states = dbCheckFixture(t, "Oracle", check)
	dbAssertState(t, states, source, model.SourceMissingDep)
	if runtime.GOOS == "windows" {
		return
	}
	bin := filepath.Join(home, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	path := dbFixture(t, filepath.Join(bin, "sqlplus"), `#!/bin/sh
[ "$*" = "-S -L -R 3 / as sysdba" ] || exit 1
[ -z "$TWO_TASK$LOCAL$SQLPATH$ORACLE_PATH" ] || exit 1
input=
while IFS= read -r line; do input="$input $line"; done
case "$input" in
*"WHENEVER SQLERROR EXIT FAILURE"*"SYS_CONTEXT('USERENV','CON_ID')"*"CDB_UNIFIED_AUDIT_TRAIL"*"REGEXP_LIKE(OBJECT_NAME"*"REGEXP_LIKE(ACTION_NAME"*"REGEXP_LIKE(SQL_TEXT"*"ORDER BY EVENT_TIMESTAMP_UTC DESC FETCH FIRST 200 ROWS ONLY"*"DBMS_OUTPUT.PUT_LINE('GUARDIAN_ORACLE_AUDIT|' || counts)"*) ;;
*) exit 1 ;;
esac
case "$GUARDIAN_AUDIT_TEST" in
denied) printf 'ORA-01031: insufficient privileges %s\n' '`+dbFixtureSecret+`'; exit 1 ;;
malformed) printf 'GUARDIAN_ORACLE_AUDIT|1|2|0|0|0|0|0\n' ;;
unmarked) printf '\n12|10|1|1|1|1|1\n\n' ;;
empty) printf '\nGUARDIAN_ORACLE_AUDIT|0|0|0|0|0|0|0\n\n' ;;
greeting) printf 'Error: maintenance notice from glogin.sql\r\nWelcome to SQL*Plus\r\nGUARDIAN_ORACLE_AUDIT|12|10|1|1|1|1|1\r\n' ;;
*) printf '\nGUARDIAN_ORACLE_AUDIT|12|10|1|1|1|1|1\n\n' ;;
esac
`)
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"TWO_TASK", "LOCAL", "SQLPATH", "ORACLE_PATH"} {
		t.Setenv(name, "ignored-test-value")
	}
	for _, tc := range []struct {
		mode string
		want model.SourceState
	}{
		{"found", model.SourceRead}, {"empty", model.SourceRead}, {"denied", model.SourceNoPermission}, {"malformed", model.SourceNoPermission},
		{"greeting", model.SourceRead}, {"unmarked", model.SourceNoPermission},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Setenv("GUARDIAN_AUDIT_TEST", tc.mode)
			items, states := dbCheckFixture(t, "Oracle", check)
			dbAssertState(t, states, source, tc.want)
			if tc.mode == "found" || tc.mode == "greeting" {
				dbAssertFindings(t, items, "集中认证失败", "DBMS_SCHEDULER", "UTL_FILE", "UTL_HTTP", "Oracle JVM 操作", "GRANT DBA")
			} else if len(items) != 0 {
				t.Fatalf("unexpected findings: %+v", items)
			}
		})
	}
}
