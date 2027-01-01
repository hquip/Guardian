package database

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"guardian/collector/shared"
	"guardian/model"
)

func dbAssertHigh(t *testing.T, items []model.PersistenceItem, source string, names ...string) {
	t.Helper()
	for _, name := range names {
		found := false
		for _, item := range items {
			if item.Location == source && strings.HasSuffix(item.Name, " "+name) && item.RiskLevel == model.RiskHigh {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing High finding %q at %q: %+v", name, source, items)
		}
	}
}

func TestDomesticDBCleanConfigs(t *testing.T) {
	dm := t.TempDir()
	dmConfig := dbFixture(t, filepath.Join(dm, "dm.ini"), "ENABLE_EXTERNAL_CALL = 0\nPWD_POLICY = 2\nENABLE_AUDIT = 0\n")
	dmSQLLog := dbFixture(t, filepath.Join(dm, "sqllog.ini"), "")
	dmLog := dbFixture(t, filepath.Join(dm, "dm_clean.log"), "startup ENABLE_EXTERNAL_CALL=0\n")
	items, states := dbCheckFixture(t, "Dameng", func(d *dbCheck) {
		d.damengFiles([]string{dmConfig}, []string{dmSQLLog}, []string{dmLog})
	})
	dbAssertFindings(t, items, "审计关闭")
	dbAssertState(t, states, dmSQLLog, model.SourceRead)
	dbAssertState(t, states, dmLog, model.SourceRead)
	for _, item := range items {
		if item.RiskLevel == model.RiskHigh {
			t.Errorf("clean Dameng defaults reported High: %+v", item)
		}
	}

	kb := t.TempDir()
	config := dbFixture(t, filepath.Join(kb, "kingbase.conf"), "listen_addresses='localhost'\narchive_command = ''\n")
	auto := dbFixture(t, filepath.Join(kb, "kingbase.auto.conf"), "")
	hba := dbFixture(t, filepath.Join(kb, "sys_hba.conf"), "local all all trust\nhost all all 127.0.0.1/32 trust\n")
	items, states = dbCheckFixture(t, "KingbaseES", func(d *dbCheck) {
		d.kingbaseFiles([]string{kb}, nil)
	})
	if len(items) > 0 {
		t.Errorf("clean KingbaseES configuration produced findings: %+v", items)
	}
	for _, path := range []string{config, auto, hba} {
		dbAssertState(t, states, path, model.SourceRead)
	}
}

func TestDamengCompromiseEvidence(t *testing.T) {
	root := t.TempDir()
	config := dbFixture(t, filepath.Join(root, "dm.ini"), "ENABLE_EXTERNAL_CALL = 1 # comment\nBIND_IP=::\nPWD_POLICY=0\n")
	logDir := filepath.Join(root, "sql trace")
	if err := os.Mkdir(logDir, 0700); err != nil {
		t.Fatal(err)
	}
	sqlConfig := dbFixture(t, filepath.Join(root, "sqllog.ini"), "FILE_PATH = 'sql trace'\n")
	log := dbFixture(t, filepath.Join(logDir, "dmsql_test.log"), `CREATE OR REPLACE FUNCTION f()
RETURN int EXTERNAL 'fixture.so';
CALL SP_CREATE_JOB('fixture');
CALL SP_ADD_JOB_STEP('fixture');
CALL DBMS_SCHEDULER.CREATE_JOB('fixture');
SELECT UTL_FILE.FOPEN('fixture');
GRANT DBA TO fixture;
`+strings.Repeat("\xd3\xc3\xbb\xa7\xc3\xfb\xbb\xf2\xc3\xdc\xc2\xeb\xb4\xed\xce\xf3\n", dbAuthThreshold))
	items, states := dbCheckFixture(t, "Dameng", func(d *dbCheck) {
		d.damengFiles([]string{config}, []string{sqlConfig}, nil)
	})
	dbAssertHigh(t, items, config, "启用外部函数")
	dbAssertHigh(t, items, log, "创建外部函数", "调度作业变更", "文件或动态库操作")
	dbAssertFindings(t, items, "监听全部地址", "口令策略关闭", "集中认证失败", "账号或 DBA 权限变更")
	dbAssertState(t, states, log, model.SourceRead)
}

func TestKingbaseCompromiseEvidence(t *testing.T) {
	root := t.TempDir()
	traceDir := filepath.Join(root, "trace")
	if err := os.Mkdir(traceDir, 0700); err != nil {
		t.Fatal(err)
	}
	dbFixture(t, filepath.Join(root, "kingbase.conf"), "log_directory='trace'\nlisten_addresses='*'\narchive_command='cp %p /backup/%f'\n")
	library := dbFixture(t, filepath.Join(root, "fixture.so"), "\x7fELF............\x00system\x00")
	auto := dbFixture(t, filepath.Join(root, "kingbase.auto.conf"), "archive_command='/bin/bash "+dbFixtureSecret+"'\n"+
		"restore_command='/bin/sh restore-fixture'\nssl_passphrase_command='powershell fixture'\n"+
		"session_preload_libraries='./fixture.so'\nlocal_preload_libraries='./fixture.so'\nshared_preload_libraries='./fixture.so'\n")
	hba := dbFixture(t, filepath.Join(root, "sys_hba.conf"), "hostssl all all 10.0.0.0/8 trust\n")
	log := dbFixture(t, filepath.Join(traceDir, "fixture.csv"), `COPY (SELECT id FROM tab) TO PROGRAM 'fixture';
SELECT sys_read_file('fixture');
CREATE FUNCTION fixture() RETURNS int AS 'fixture' LANGUAGE C;
ALTER SYSTEM SET archive_command = 'fixture';
CREATE EVENT TRIGGER fixture ON ddl_command_end EXECUTE FUNCTION fixture();
SELECT kdb_schedule.schedule('fixture');
CREATE ROLE fixture SUPERUSER;
`+strings.Repeat("FATAL: user authentication failed\n", dbAuthThreshold))
	items, states := dbCheckFixture(t, "KingbaseES", func(d *dbCheck) {
		d.verify = func(string, model.SourceScope) shared.PkgFileStatus { return shared.PkgUnowned }
		d.kingbaseFiles([]string{root}, nil)
	})
	dbAssertHigh(t, items, auto, "异常 archive_command", "异常 restore_command", "异常 ssl_passphrase_command", "预加载库完整性异常")
	dbAssertHigh(t, items, hba, "sys_hba.conf 远程 trust")
	dbAssertHigh(t, items, log, "COPY PROGRAM 命令", "数据库文件操作", "本地或非可信语言函数", "持久化命令设置变更",
		"创建事件触发器", "调度作业变更", "创建超级用户")
	dbAssertFindings(t, items, "监听全部地址", "集中认证失败")
	dbAssertState(t, states, library, model.SourceRead)
}

func TestKingbaseAutoConfigInSeparateDataDirectory(t *testing.T) {
	root := t.TempDir()
	dbFixture(t, filepath.Join(root, "kingbase.conf"), "data_directory='data'\n")
	dbFixture(t, filepath.Join(root, "kingbase.auto.conf"), "archive_command='cp %p /backup/%f'\n")
	data := filepath.Join(root, "data")
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	auto := dbFixture(t, filepath.Join(data, "kingbase.auto.conf"), "archive_command='/bin/bash fixture'\n")
	items, states := dbCheckFixture(t, "KingbaseES", func(d *dbCheck) {
		d.kingbaseFiles([]string{root}, nil)
	})
	dbAssertHigh(t, items, auto, "异常 archive_command")
	dbAssertState(t, states, auto, model.SourceRead)
}

func TestDomesticDBUnreadSources(t *testing.T) {
	for _, engine := range []string{"Dameng", "KingbaseES"} {
		t.Run(engine, func(t *testing.T) {
			root := t.TempDir()
			config, logs := "dm.ini", "log"
			if engine == "KingbaseES" {
				config, logs = "kingbase.conf", "sys_log"
			}
			unread := filepath.Join(root, config)
			if err := os.Mkdir(unread, 0700); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(root, logs)
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			filename := "dm_long.log"
			if engine == "KingbaseES" {
				filename = "kingbase-long.log"
			}
			long := dbFixture(t, filepath.Join(dir, filename), strings.Repeat("0", dbLogLimit+10))
			items, states := dbCheckFixture(t, engine, func(d *dbCheck) {
				if engine == "Dameng" {
					d.damengFiles([]string{unread}, nil, damengLogPaths(root))
				} else {
					d.kingbaseFiles([]string{root}, nil)
				}
			})
			if len(items) != 0 {
				t.Fatalf("unread sources fabricated findings: %+v", items)
			}
			dbAssertState(t, states, unread, model.SourceNoPermission)
			dbAssertState(t, states, long, model.SourceHitLimit)
		})
	}
}

func TestDomesticDBPermissionDeniedDiscovery(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("chmod permission fixture requires an unprivileged POSIX user")
	}
	dir := t.TempDir()
	path := dbFixture(t, filepath.Join(dir, "dm_test.log"), "GRANT DBA TO fixture;")
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0100); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
	items, states := dbCheckFixture(t, "Dameng", func(d *dbCheck) {
		d.domesticDBLogs([]string{filepath.Join(dir, "*.log"), path}, damengLogSignals, damengAuthFailure)
	})
	if len(items) != 0 {
		t.Fatalf("reported findings without reading the evidence: %+v", items)
	}
	dbAssertState(t, states, dir, model.SourceNoPermission)
	dbAssertState(t, states, path, model.SourceNoPermission)
}

func TestDamengRuntimeMetadata(t *testing.T) {
	dbCLIStub(t, "disql", `test "$1 $2 $3 $4 $5" = "-L -S /@127.0.0.1 as sysdba" || exit 1
while IFS= read -r line; do
  case "$line" in
    *'FROM V$DM_INI'*) printf '1  GUARDIAN_DM_INI|1\n';;
    *'COUNT(*) FROM SYSJOB.SYSJOBS;'*) printf 'GUARDIAN_DM_JOBS|2\n';;
    *'COUNT(*) FROM SYSJOB.SYSJOBSTEPS;'*) printf 'GUARDIAN_DM_STEPS|3\n';;
    *'JOIN SYSJOB.SYSJOBS'*) printf 'GUARDIAN_DM_RISKY_STEPS|1\n';;
    *'SYS.DBA_SOURCE'*) printf 'GUARDIAN_DM_EXTERNAL|1\n';;
  esac
done`)
	items, states := dbCheckFixture(t, "Dameng", func(d *dbCheck) { d.damengRuntime([]string{"disql"}) })
	dbAssertHigh(t, items, "disql CLI: V$DM_INI", "启用外部函数")
	dbAssertHigh(t, items, "disql CLI: SYSJOB 作业步骤命令", "危险作业步骤")
	dbAssertHigh(t, items, "disql CLI: DBA_SOURCE", "外部函数持久化")
	dbAssertState(t, states, "disql CLI: SYSJOB.SYSJOBS", model.SourceRead)
	dbAssertState(t, states, "disql CLI: SYSJOB.SYSJOBSTEPS", model.SourceRead)
	dbAssertState(t, states, "disql CLI: V$AUDITRECORDS", model.SourceNoPermission)
}

func TestKingbaseRuntimeMetadata(t *testing.T) {
	dbCLIStub(t, "ksql", `test "$1 $2" = "-X -w" || exit 1
for arg do last=$arg; done
case "$last" in
  *GUARDIAN_KB_CATALOG*) printf 'GUARDIAN_KB_CATALOG|sys\nGUARDIAN_KB_PRELOAD|\nGUARDIAN_KB_ARCHIVE|2f62696e2f7368\nGUARDIAN_KB_DYNAMIC|\nGUARDIAN_KB_DATA|\n';;
  *sys_catalog.sys_database*) printf '617070\n';;
  *sys_catalog.sys_proc*) printf '1\n';;
  *sys_catalog.sys_event_trigger*) printf '1\n';;
  *) exit 1;;
esac`)
	items, states := dbCheckFixture(t, "KingbaseES", func(d *dbCheck) { d.kingbaseRuntime([]string{"ksql"}, "") })
	const source = "ksql CLI: 本地默认实例"
	dbAssertHigh(t, items, source+" / archive_command", "异常 archive_command")
	dbAssertHigh(t, items, source+" / app / sys_proc", "本地或非可信语言函数")
	dbAssertFindings(t, items, "事件触发器持久化")
	dbAssertState(t, states, source+" / shared_preload_libraries", model.SourceRead)
	dbAssertState(t, states, source+" / app / sys_event_trigger", model.SourceRead)
}

func TestDomesticDBClientCoverage(t *testing.T) {
	for _, tc := range []struct {
		engine, cli, source string
		run                 func(*dbCheck, []string)
	}{
		{"Dameng", "disql", "disql CLI", (*dbCheck).damengRuntime},
		{"KingbaseES", "ksql", "ksql CLI: 本地默认实例", func(d *dbCheck, names []string) { d.kingbaseRuntime(names, "") }},
	} {
		t.Run(tc.cli, func(t *testing.T) {
			t.Setenv("PATH", t.TempDir())
			items, states := dbCheckFixture(t, tc.engine, func(d *dbCheck) { tc.run(d, []string{tc.cli}) })
			dbAssertState(t, states, tc.source, model.SourceMissingDep)
			if len(items) != 0 {
				t.Fatalf("missing client fabricated findings: %+v", items)
			}
			dbCLIStub(t, tc.cli, "printf 'ERROR: authentication failed' >&2; exit 1")
			items, states = dbCheckFixture(t, tc.engine, func(d *dbCheck) { tc.run(d, []string{tc.cli}) })
			dbAssertState(t, states, tc.source, model.SourceNoPermission)
			if len(items) != 0 {
				t.Fatalf("authentication failure fabricated findings: %+v", items)
			}
			dbCLIStub(t, tc.cli, "printf 'connection refused' >&2; exit 1")
			items, states = dbCheckFixture(t, tc.engine, func(d *dbCheck) { tc.run(d, []string{tc.cli}) })
			dbAssertState(t, states, tc.source, model.SourceUnavailable)
			if len(items) != 0 {
				t.Fatalf("connection refusal fabricated findings: %+v", items)
			}
		})
	}
}
