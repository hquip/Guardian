package database

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf8"

	"guardian/model"
)

var damengLogSignals = []dbSignal{
	dbSig(`\bENABLE_EXTERNAL_CALL\b(?:\s*=\s*|['"]\s*,\s*)1\b`, "启用外部函数", 65),
	dbSig(`\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE)\b[^;]{0,500}\bEXTERNAL\s+['"]`, "创建外部函数", 70),
	dbSig(`\b(?:SP_CREATE_JOB|SP_ADD_JOB_STEP|DBMS_SCHEDULER\s*\.\s*[\w$]+)\s*\(`, "调度作业变更", 60),
	dbSig(`\b(?:UTL_FILE\s*\.\s*[\w$]+|LOAD_LIBRARY)\s*\(`, "文件或动态库操作", 60),
	dbSig(`\b(?:GRANT\s+DBA|CREATE\s+USER)\b`, "账号或 DBA 权限变更", 45),
}

var damengAuthFailure = regexp.MustCompile(`(?i)\b(?:invalid username or password|login failed)\b|用户名或密码错误`)

var kingbaseLogSignals = []dbSignal{
	dbSig(`\bCOPY\s+[^;]{1,500}\b(?:FROM|TO)\s+PROGRAM\b`, "COPY PROGRAM 命令", 75),
	dbSig(`\b(?:sys_read_file|pg_read_file|sys_ls_dir|lo_import|lo_export)\s*\(`, "数据库文件操作", 60),
	dbSig(`\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE)\b[^;]{0,500}\bLANGUAGE\s+"?(?:C|plpython[23]?u|plperlu|plsh)\b`, "本地或非可信语言函数", 70),
	dbSig(`\bALTER\s+SYSTEM\s+SET\s+"?(?:archive_command|restore_command|ssl_passphrase_command)\b`, "持久化命令设置变更", 65),
	dbSig(`\bCREATE\s+EVENT\s+TRIGGER\b`, "创建事件触发器", 60),
	dbSig(`\b(?:kdb_schedule|sys_cron|pg_cron|cron)\s*\.\s*[\w$]+\s*\(|\bCREATE\s+EXTENSION\s+(?:IF\s+NOT\s+EXISTS\s+)?"?(?:kdb_schedule|sys_cron|pg_cron)\b`, "调度作业变更", 60),
	dbSig(`\bCREATE\s+(?:ROLE|USER)\s+[^;\r\n]{1,500}\bSUPERUSER\b`, "创建超级用户", 65),
}

var kingbaseAuthFailure = regexp.MustCompile(`(?i)password authentication failed|FATAL:.*authentication failed|认证失败`)

var domesticDBAuthText = strings.NewReplacer(
	"\xd3\xc3\xbb\xa7\xc3\xfb\xbb\xf2\xc3\xdc\xc2\xeb\xb4\xed\xce\xf3", "用户名或密码错误",
	"\xc8\xcf\xd6\xa4\xca\xa7\xb0\xdc", "认证失败",
)

func (d *dbCheck) domesticDBLogs(patterns []string, signals []dbSignal, auth *regexp.Regexp) {
	for _, path := range d.domesticDBPaths(patterns) {
		if content, ok := d.read(path, dbLogLimit, true); ok {
			if !utf8.ValidString(content) {
				content = domesticDBAuthText.Replace(content)
			}
			d.matchDBLog(path, content, signals, auth)
		}
	}
}

func collectDamengCompromise(src model.SourceScope) []model.PersistenceItem {
	d := dbCheck{src: src, engine: "Dameng"}
	roots := dbPaths([]string{"/opt/dmdbms", "/dm8", "/home/dmdba/dmdbms", "/data/dmdata"}, nil)
	if runtime.GOOS == "windows" {
		roots = append(roots, `C:\dmdbms`, `D:\dmdbms`)
	}
	roots = append(roots, dbEnvPaths("DM_HOME", "")...)
	roots, installed := d.domesticDBRoots(roots)
	var configs, sqlLogs []string
	for _, root := range roots {
		configs = append(configs, domesticDBJoin(root, "dm.ini", "*/dm.ini", "data/*/dm.ini")...)
		sqlLogs = append(sqlLogs, domesticDBJoin(root, "sqllog.ini", "*/sqllog.ini", "data/*/sqllog.ini")...)
	}
	logs := dbPaths([]string{"/var/log/dm*/*.log"}, nil)
	for _, root := range roots {
		logs = append(logs, damengLogPaths(root)...)
	}
	d.damengFiles(configs, sqlLogs, logs)
	svc := dbPaths([]string{"/etc/dm_svc.conf"}, []string{"SystemRoot/System32/dm_svc.conf"})
	for _, root := range roots {
		svc = append(svc, filepath.Join(root, "dm_svc.conf"))
	}
	for _, path := range d.paths(svc) {
		d.read(path, dbConfigLimit, false)
	}
	names := domesticDBClients("disql", roots)
	if installed || domesticDBClientPresent(names) {
		d.damengRuntime(names)
	} else {
		d.src.NotFound("disql CLI", "未发现本地达梦安装")
	}
	return d.items
}

func damengLogPaths(root string) []string {
	return domesticDBJoin(root, "log/dm_*.log", "log/dmsql_*.log", "log/dmap_*.log", "log/dmserver*.log")
}

func (d *dbCheck) damengFiles(configs, sqlLogs, logs []string) {
	for _, path := range d.domesticDBPaths(configs) {
		text, ok := d.read(path, dbConfigLimit, false)
		if !ok {
			continue
		}
		cfg := dbKeyValues(text, false)
		if cfg["enable_external_call"] == "1" {
			d.damengExternalCall(path)
		}
		if dbWildcard(cfg["listen_ip"]) || dbWildcard(cfg["bind_ip"]) {
			d.finding(path, "监听全部地址", "LISTEN_IP 或 BIND_IP 允许监听全部网络接口", 30)
		}
		if cfg["pwd_policy"] == "0" {
			d.finding(path, "口令策略关闭", "PWD_POLICY=0", 25)
		}
		if cfg["enable_audit"] == "0" {
			d.finding(path, "审计关闭", "ENABLE_AUDIT=0", 15)
		}
		logs = append(logs, damengLogPaths(filepath.Dir(path))...)
	}
	for _, path := range d.domesticDBPaths(sqlLogs) {
		text, ok := d.read(path, dbConfigLimit, false)
		if !ok {
			continue
		}
		for line := range strings.SplitSeq(strings.TrimPrefix(text, "\ufeff"), "\n") {
			key, value, _ := strings.Cut(line, "=")
			if strings.EqualFold(strings.TrimSpace(key), "FILE_PATH") {
				if dir := dbLogPath(filepath.Dir(path), dbSetting(value)); dir != "" {
					logs = append(logs, filepath.Join(dir, "*.log"))
				}
			}
		}
	}
	d.domesticDBLogs(logs, damengLogSignals, damengAuthFailure)
}

func (d *dbCheck) damengExternalCall(source string) {
	d.finding(source, "启用外部函数", "ENABLE_EXTERNAL_CALL=1 允许数据库调用外部代码", 70)
}

func (d *dbCheck) damengRuntime(names []string) {
	const source = "disql CLI"
	script := fmt.Sprintf(`SET HEADING OFF
SET FEEDBACK OFF
SET LINESIZE 256
SELECT 'GUARDIAN_DM_INI|' || PARA_VALUE FROM V$DM_INI WHERE PARA_NAME = 'ENABLE_EXTERNAL_CALL';
SELECT 'GUARDIAN_DM_JOBS|' || COUNT(*) FROM SYSJOB.SYSJOBS;
SELECT 'GUARDIAN_DM_STEPS|' || COUNT(*) FROM SYSJOB.SYSJOBSTEPS;
SELECT 'GUARDIAN_DM_RISKY_STEPS|' || COUNT(*) FROM SYSJOB.SYSJOBSTEPS S JOIN SYSJOB.SYSJOBS J ON J.ID = S.JOBID
WHERE REGEXP_LIKE(S.COMMAND, 'ENABLE_EXTERNAL_CALL|LOAD_LIBRARY|UTL_FILE|[[:space:]]EXTERNAL[[:space:]]|/bin/(ba)?sh|cmd[.]exe|powershell|/dev/shm/', 'i');
SELECT 'GUARDIAN_DM_EXTERNAL|' || COUNT(*) FROM (
    SELECT DISTINCT OWNER, NAME, TYPE FROM SYS.DBA_SOURCE WHERE TYPE IN ('FUNCTION','PROCEDURE')
    AND REGEXP_LIKE(TEXT, '[[:space:]]EXTERNAL[[:space:]]+[''"]', 'i')
) EXTERNAL_ROUTINES;
SELECT 'GUARDIAN_DM_AUDIT|' || COUNT(*) || '|' ||
    COALESCE(SUM(CASE WHEN NOT REGEXP_LIKE(SQL_TEXT, '^[[:space:]]*SELECT[[:space:]]+''GUARDIAN_DM_', 'i')
        AND REGEXP_LIKE(SQL_TEXT, 'ENABLE_EXTERNAL_CALL|LOAD_LIBRARY|UTL_FILE|SP_CREATE_JOB|SP_ADD_JOB_STEP|DBMS_SCHEDULER|[[:space:]]EXTERNAL[[:space:]]', 'i') THEN 1 ELSE 0 END),0)
    FROM (SELECT SQL_TEXT FROM V$AUDITRECORDS ORDER BY OPTIME DESC LIMIT %d) RECENT_AUDIT;
EXIT
`, dbAuthWindow)
	output, ok := d.cliInput(source, names, []string{"-L", "-S", "/@127.0.0.1", "as", "sysdba"}, nil, script, "", nil)
	if !ok {
		return
	}
	fields := domesticDBFields(output, "GUARDIAN_DM_")
	ini := source + ": V$DM_INI"
	switch fields["INI"] {
	case "0", "1":
		d.src.Read(ini, 1, "")
		if fields["INI"] == "1" {
			d.damengExternalCall(ini)
		}
	default:
		d.src.NoPermission(ini, "未取得 ENABLE_EXTERNAL_CALL 查询结果")
	}
	for _, item := range []struct{ key, table string }{{"JOBS", "SYSJOB.SYSJOBS"}, {"STEPS", "SYSJOB.SYSJOBSTEPS"}} {
		path := source + ": " + item.table
		if n, err := strconv.Atoi(fields[item.key]); err == nil && n >= 0 {
			d.src.Read(path, n, "")
		} else {
			d.src.NoPermission(path, "未取得作业元数据；实例可能未初始化作业系统")
		}
	}
	d.countFinding(source+": SYSJOB 作业步骤命令", "危险作业步骤", "作业步骤包含外部代码、文件操作或命令执行特征", 70, fields["RISKY_STEPS"])
	d.countFinding(source+": DBA_SOURCE", "外部函数持久化", "存在外部函数或过程，需核验外部代码来源", 65, fields["EXTERNAL"])
	audit := source + ": V$AUDITRECORDS"
	if counts, valid := d.aggregateCounts(audit, strings.Split(fields["AUDIT"], "|"), 1); valid {
		d.src.Read(audit, counts[0], "最近最多 200 条审计记录")
		if counts[1] > 0 {
			d.finding(audit, "审计记录中存在危险操作", fmt.Sprintf("审计记录包含外部函数、文件操作或调度变更特征（%d 条）", counts[1]), 65)
		}
	}
	if len(fields) == 0 {
		d.src.NoPermission(source, "未取得元数据（认证、权限或查询失败）")
	}
}

func collectKingbaseCompromise(src model.SourceScope) []model.PersistenceItem {
	d := dbCheck{src: src, engine: "KingbaseES"}
	serverPatterns := dbPaths([]string{"/opt/Kingbase/ES/V*/Server"}, []string{"ProgramFiles/Kingbase/ES/*/Server"})
	serverPatterns = append(serverPatterns, dbEnvPaths("KINGBASE_HOME", "Server", "")...)
	dataPatterns := dbPaths([]string{"/opt/Kingbase/ES/V*/data", "/home/kingbase/Kingbase/ES/*/data", "/data/kingbase*"},
		[]string{"ProgramFiles/Kingbase/ES/*/data"})
	if runtime.GOOS == "windows" {
		dataPatterns = append(dataPatterns, `C:\Kingbase\*`, `C:\Kingbase\*\data`)
		serverPatterns = append(serverPatterns, `C:\Kingbase\*\Server`, `C:\Kingbase\*`)
	}
	dataPatterns = append(dataPatterns, dbEnvPaths("KINGBASE_DATA", "")...)
	dataPatterns = append(dataPatterns, dbEnvPaths("KINGBASE_HOME", "data", "../data")...)
	servers, serverFound := d.domesticDBRoots(serverPatterns)
	data, dataFound := d.domesticDBRoots(dataPatterns)
	d.kingbaseFiles(data, servers)
	names := domesticDBClients("ksql", servers)
	if serverFound || dataFound || domesticDBClientPresent(names) {
		d.kingbaseRuntime(names, domesticDBLibDir(servers))
	} else {
		d.src.NotFound("ksql CLI", "未发现本地金仓安装")
	}
	return d.items
}

func (d *dbCheck) kingbaseFiles(data, servers []string) {
	var logs, hbas []string
	for _, root := range d.paths(data) {
		pkglibdir := domesticDBLibDir(append([]string{filepath.Join(filepath.Dir(root), "Server")}, servers...))
		cfg, sources := make(map[string]string), make(map[string]string)
		load := func(path string) {
			if text, ok := d.read(path, dbConfigLimit, false); ok {
				for key, val := range dbKeyValues(text, false) {
					cfg[key], sources[key] = val, path
				}
			}
		}
		load(filepath.Join(root, "kingbase.conf"))
		load(filepath.Join(root, "kingbase.auto.conf"))
		dataDir := root
		if value := cfg["data_directory"]; value != "" {
			dataDir = dbLogPath(root, value)
			if shared.PathKey(dataDir) != shared.PathKey(root) {
				load(filepath.Join(dataDir, "kingbase.auto.conf"))
			}
		}
		hba := dbLogPath(root, cfg["hba_file"])
		if hba == "" {
			hba = filepath.Join(root, "sys_hba.conf")
		}
		hbas = append(hbas, hba)
		logs = append(logs, domesticDBJoin(dataDir, "sys_log/kingbase-*.log", "sys_log/*.csv", "log/kingbase-*.log")...)
		if dir := dbLogPath(dataDir, cfg["log_directory"]); dir != "" {
			logs = append(logs, domesticDBJoin(dir, "*.log", "*.csv", "*.json")...)
		}
		if dbWildcard(cfg["listen_addresses"]) {
			d.finding(sources["listen_addresses"], "监听全部地址", "listen_addresses 允许监听全部网络接口", 30)
		}
		dynamicPath, configured := cfg["dynamic_library_path"]
		if !configured {
			dynamicPath = "$libdir"
		}
		for _, key := range []string{"shared_preload_libraries", "local_preload_libraries", "session_preload_libraries"} {
			d.kingbasePreloads(sources[key], key, cfg[key], pkglibdir, dynamicPath, dataDir)
		}
		for _, key := range []string{"archive_command", "restore_command", "ssl_passphrase_command"} {
			d.kingbaseCommand(sources[key], key, cfg[key])
		}
	}
	d.hostBasedAuthFiles(hbas, "sys_hba.conf")
	d.domesticDBLogs(logs, kingbaseLogSignals, kingbaseAuthFailure)
}

func (d *dbCheck) kingbasePreloads(source, key, value, pkglibdir, dynamicPath, dataDir string) {
	for _, library := range pgPreloadNames(value) {
		if dbSuspiciousLibraryPath(library) {
			d.finding(source, "可疑预加载路径", key+" 引用临时目录中的库", 70)
		}
		d.pgPreloadLibrary(source, library, pkglibdir, dynamicPath, dataDir)
	}
}

func (d *dbCheck) kingbaseCommand(source, key, command string) {
	if command == "" || command == "(disabled)" {
		return
	}
	if pgSuspiciousCommand.MatchString(command) {
		d.finding(source, "异常 "+key, "持久化命令包含脚本执行、联网或临时目录特征", 65)
	} else {
		d.finding(source, "已配置 "+key, "数据库能够执行此命令，需核验其用途", 25)
	}
}

func (d *dbCheck) ksql(source string, names []string, database, query string) (string, bool) {
	return d.cli(source, names, []string{"-X", "-w", "-A", "-t", "-q", "-h", "127.0.0.1", "-p", "54321", "-v", "ON_ERROR_STOP=1",
		"-d", "dbname='" + strings.NewReplacer(`\`, `\\`, "'", `\'`).Replace(database) + "'", "-c", query},
		[]string{"PG", "KINGBASE"})
}

func (d *dbCheck) kingbaseRuntime(names []string, pkglibdir string) {
	const source = "ksql CLI: 本地默认实例"
	const discovery = `SELECT 'GUARDIAN_KB_CATALOG|' || CASE WHEN version() NOT ILIKE '%Kingbase%' THEN 'unknown' WHEN to_regclass('sys_catalog.sys_proc') IS NOT NULL
THEN 'sys' WHEN to_regclass('pg_catalog.pg_proc') IS NOT NULL THEN 'pg' ELSE 'unknown' END
UNION ALL SELECT 'GUARDIAN_KB_PRELOAD|' || encode(convert_to(current_setting('shared_preload_libraries'),'UTF8'),'hex')
UNION ALL SELECT 'GUARDIAN_KB_ARCHIVE|' || encode(convert_to(current_setting('archive_command'),'UTF8'),'hex')
UNION ALL SELECT 'GUARDIAN_KB_DYNAMIC|' || encode(convert_to(current_setting('dynamic_library_path'),'UTF8'),'hex')
UNION ALL SELECT 'GUARDIAN_KB_DATA|' || encode(convert_to(current_setting('data_directory'),'UTF8'),'hex');`
	output, ok := d.ksql(source, names, "template1", discovery)
	if !ok {
		return
	}
	fields := domesticDBFields(output, "GUARDIAN_KB_")
	settings := make(map[string]string)
	for _, item := range []struct{ key, name string }{
		{"PRELOAD", "shared_preload_libraries"}, {"ARCHIVE", "archive_command"}, {"DYNAMIC", "dynamic_library_path"}, {"DATA", "data_directory"},
	} {
		value, found := fields[item.key]
		decoded, valid := dbHexText(value)
		if !found || !valid {
			d.src.NoPermission(source+" / "+item.name, "未取得运行时配置")
			continue
		}
		settings[item.key] = decoded
		d.src.Read(source+" / "+item.name, 1, "")
	}
	d.kingbasePreloads(source+" / shared_preload_libraries", "shared_preload_libraries", settings["PRELOAD"], pkglibdir, settings["DYNAMIC"], settings["DATA"])
	d.kingbaseCommand(source+" / archive_command", "archive_command", settings["ARCHIVE"])
	catalog := fields["CATALOG"]
	if catalog != "sys" && catalog != "pg" {
		d.src.NoPermission(source, "未识别实例的系统目录")
		return
	}
	listSource := source + " / 数据库列表"
	listSQL := fmt.Sprintf("SELECT encode(convert_to(datname,'UTF8'),'hex') FROM %[1]s_catalog.%[1]s_database WHERE NOT datistemplate AND datallowconn ORDER BY datname LIMIT %[2]d", catalog, dbInventoryLimit+1)
	output, ok = d.ksql(listSource, names, "template1", listSQL)
	if !ok {
		return
	}
	var databases []string
	d.inventory(listSource, output, dbInventoryLimit, func(row string) bool {
		name, valid := dbHexText(row)
		if !valid || name == "" {
			return false
		}
		databases = append(databases, name)
		return true
	})
	for _, db := range databases {
		d.kingbaseDatabase(names, source+" / "+dbDisplay(db), catalog, db)
	}
}

func (d *dbCheck) kingbaseDatabase(names []string, source, catalog, database string) {
	routines := fmt.Sprintf(`SELECT COUNT(*) FROM %[1]s_catalog.%[1]s_proc p
JOIN %[1]s_catalog.%[1]s_language l ON p.prolang = l.oid WHERE p.oid >= 16384
AND ((l.lanispl AND NOT l.lanpltrusted) OR (l.lanname = 'c' AND NOT EXISTS (
    SELECT 1 FROM %[1]s_catalog.%[1]s_depend d JOIN %[1]s_catalog.%[1]s_extension e ON d.refobjid = e.oid
    WHERE d.classid = '%[1]s_catalog.%[1]s_proc'::regclass AND d.refclassid = '%[1]s_catalog.%[1]s_extension'::regclass
    AND d.objid = p.oid AND d.deptype = 'e' AND e.extname IN ('pg_stat_statements','sys_stat_statements','pgaudit','sysaudit','pgcrypto')
)));`, catalog)
	if value, ok := d.ksql(source+" / "+catalog+"_proc", names, database, routines); ok {
		d.countFinding(source+" / "+catalog+"_proc", "本地或非可信语言函数", "存在新建的 C 语言或非可信过程语言例程", 65, value)
	}
	triggers := fmt.Sprintf("SELECT COUNT(*) FROM %[1]s_catalog.%[1]s_event_trigger WHERE evtenabled <> 'D' AND oid >= 16384", catalog)
	if value, ok := d.ksql(source+" / "+catalog+"_event_trigger", names, database, triggers); ok {
		d.countFinding(source+" / "+catalog+"_event_trigger", "事件触发器持久化", "存在已启用的用户事件触发器，需核验其执行函数", 45, value)
	}
}

func domesticDBFields(output, prefix string) map[string]string {
	values := make(map[string]string)
	seen := make(map[string]bool)
	for row := range strings.SplitSeq(output, "\n") {
		row = strings.TrimSpace(row)
		if lineNum, rest, found := strings.Cut(row, " "); found {
			if _, err := strconv.Atoi(lineNum); err == nil {
				row = strings.TrimSpace(rest)
			}
		}
		if payload, ok := strings.CutPrefix(row, prefix); ok {
			if key, value, found := strings.Cut(payload, "|"); found {
				if seen[key] {
					delete(values, key)
				} else {
					values[key] = strings.TrimSpace(value)
					seen[key] = true
				}
			}
		}
	}
	return values
}

func domesticDBClients(name string, roots []string) []string {
	exe := name
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	names := []string{name}
	for _, root := range roots {
		names = append(names, filepath.Join(root, "bin", exe))
	}
	return names
}

func domesticDBClientPresent(names []string) bool {
	for _, name := range names {
		if _, err := exec.LookPath(name); !errors.Is(err, exec.ErrNotFound) && !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

func domesticDBLibDir(roots []string) string {
	for _, root := range roots {
		if path := filepath.Join(root, "lib"); !NonlocalPath(path) {
			if info, err := os.Stat(path); err == nil && info.IsDir() {
				return path
			}
		}
	}
	return ""
}

func domesticDBJoin(root string, paths ...string) []string {
	for i, path := range paths {
		paths[i] = filepath.Join(root, filepath.FromSlash(path))
	}
	return paths
}

func (d *dbCheck) domesticDBRoots(patterns []string) ([]string, bool) {
	var dirs []string
	detected := false
	for _, path := range d.domesticDBPaths(patterns) {
		if !filepath.IsAbs(path) {
			d.src.NoPermission(path, "安装路径不是本地绝对路径")
			continue
		}
		st, err := os.Stat(path)
		if err != nil {
			detected = detected || errors.Is(err, os.ErrPermission)
			d.fileError(path, err)
		} else if st.IsDir() {
			dirs = append(dirs, path)
			detected = true
		}
	}
	return dirs, detected
}

func (d *dbCheck) domesticDBPaths(patterns []string) []string {
	const maxEntries = 4096
	var paths []string
	seen := make(map[string]bool)
	for _, pattern := range patterns {
		if pattern == "" {
			continue
		}
		if NonlocalPath(pattern) {
			d.src.NoPermission(d.engine+" 文件发现", "不读取网络或设备路径")
			continue
		}
		matched, gap := false, false
		var walk func(string, bool)
		walk = func(path string, expanded bool) {
			if len(paths) >= dbPathLimit {
				gap = true
				d.src.HitLimit(d.engine+" 文件发现", len(paths), "达到数据库来源路径数上限")
				return
			}
			i := strings.IndexAny(path, "*?[")
			if i < 0 {
				if expanded {
					if _, err := os.Lstat(path); err != nil {
						if !errors.Is(err, os.ErrNotExist) {
							gap = true
							d.fileError(path, err)
						}
						return
					}
				}
				matched = true
				key := pgHBAPathKey(path)
				if !seen[key] {
					seen[key] = true
					paths = append(paths, path)
				}
				return
			}
			dir, _ := filepath.Split(path[:i])
			segment, rest, _ := strings.Cut(path[len(dir):], string(filepath.Separator))
			f, err := os.Open(filepath.Clean(dir))
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					gap = true
					d.fileError(filepath.Clean(dir), err)
				}
				return
			}
			entries, err := f.ReadDir(maxEntries + 1)
			f.Close()
			if err != nil && err != io.EOF {
				gap = true
				d.fileError(filepath.Clean(dir), err)
				return
			}
			if len(entries) > maxEntries {
				gap = true
				d.src.HitLimit(pattern, maxEntries, "达到目录扫描条目上限")
			}
			for _, e := range entries[:min(len(entries), maxEntries)] {
				ok, err := filepath.Match(segment, e.Name())
				if err != nil {
					gap = true
					d.src.NoPermission(pattern, "无法识别数据库来源路径模式")
					return
				}
				if ok && (rest == "" || e.IsDir() || e.Type()&os.ModeSymlink != 0) {
					walk(filepath.Join(dir, e.Name(), rest), true)
				}
			}
		}
		walk(filepath.Clean(pattern), false)
		if !matched && !gap {
			d.src.NotFound(pattern, "未发现匹配的数据库来源")
		}
		if len(paths) >= dbPathLimit {
			d.src.HitLimit(d.engine+" 文件发现", len(paths), "达到数据库来源路径数上限")
			break
		}
	}
	return paths
}
