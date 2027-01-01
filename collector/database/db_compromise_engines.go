package database

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

var mssqlLogSignals = []dbSignal{
	dbSig(`\bxp_cmdshell\b`, "xp_cmdshell", 55),
	dbSig(`\bclr enabled\b`, "CLR 安全配置变动", 40),
	dbSig(`\bsp_oacreate\b|\bole automation procedures\b`, "OLE Automation", 50),
	dbSig(`\b(?:sql\s*server\s*agent|sqlagent|job(?:\s+step)?)[^\n]{0,350}\b(?:cmdexec|powershell|xp_cmdshell|sp_oacreate)\b`, "SQL Agent 高风险作业", 60),
}

var mssqlAuthFailure = regexp.MustCompile(`(?im)^.*\blogin failed for user\b`)

func collectMSSQLCompromise(src model.SourceScope) []model.PersistenceItem {
	d := dbCheck{src: src, engine: "MSSQL", mssqlInstalled: mssqlInstallationFound(dbPaths(
		[]string{"/var/opt/mssql", "/opt/mssql/bin/sqlservr", "/etc/mssql/mssql.conf"},
		[]string{"ProgramFiles/Microsoft SQL Server/MSSQL*/MSSQL", "ProgramW6432/Microsoft SQL Server/MSSQL*/MSSQL"},
	))}
	d.mssqlFiles(
		dbPaths([]string{"/var/opt/mssql/mssql.conf", "/etc/mssql/mssql.conf"}, []string{"ProgramFiles/Microsoft SQL Server/MSSQL*/MSSQL/mssql.conf"}),
		dbPaths([]string{"/var/opt/mssql/log/errorlog", "/var/opt/mssql/log/errorlog.[1-3]", "/var/opt/mssql/log/sqlagent.out"},
			[]string{"ProgramFiles/Microsoft SQL Server/MSSQL*/MSSQL/Log/ERRORLOG", "ProgramFiles/Microsoft SQL Server/MSSQL*/MSSQL/Log/ERRORLOG.[1-3]", "ProgramFiles/Microsoft SQL Server/MSSQL*/MSSQL/Log/SQLAGENT.OUT"}),
	)
	d.mssqlRuntime()
	return d.items
}

var mssqlRegistryInstalledFn = mssqlRegistryInstalled

func mssqlInstallationFound(paths []string) bool {
	for _, path := range paths {
		if NonlocalPath(path) {
			continue
		}
		if matches, _ := filepath.Glob(path); len(matches) != 0 {
			return true
		}
	}
	return mssqlRegistryInstalledFn()
}

func (d *dbCheck) mssqlFiles(configs, logs []string) {
	for _, path := range d.paths(configs) {
		content, ok := d.read(path, dbConfigLimit, false)
		if !ok {
			continue
		}
		cfg := dbKeyValues(content, false)
		if log := cfg["errorlogfile"]; log != "" {
			logs = append(logs, dbLogPath(filepath.Dir(path), log))
		}
		if dbWildcard(cfg["ipaddress"]) {
			d.finding(path, "监听全部地址", "配置显式允许监听全部网络接口，需核查访问控制", 30)
		}
		if mssqlAgentEnabled(content) {
			d.finding(path, "启用 SQL Agent", "已启用作业代理，需核验作业定义及执行身份", 15)
		}
	}
	d.logs(logs, mssqlLogSignals, mssqlAuthFailure)
}

func mssqlAgentEnabled(content string) bool {
	agent := false
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section, _, _ := strings.Cut(line[1:], "]")
			agent = strings.EqualFold(section, "sqlagent")
		}
		if key, value, ok := strings.Cut(line, "="); agent && ok && strings.EqualFold(strings.TrimSpace(key), "enabled") {
			return containsDBValue([]string{"true", "1"}, strings.ToLower(dbSetting(value)))
		}
	}
	return false
}

func (d *dbCheck) mssqlRuntime() {
	queries := []struct {
		name, sql, reason string
		score             int
	}{
		{"xp_cmdshell", "SELECT COUNT(*) FROM sys.configurations WHERE name = 'xp_' + 'cmdshell' AND value_in_use = 1", "实例启用了操作系统命令执行功能", 65},
		{"CLR", "SELECT COUNT(*) FROM sys.configurations WHERE name = 'clr ' + 'enabled' AND value_in_use = 1", "实例启用了用户 CLR 代码执行", 40},
		{"OLE Automation", "SELECT COUNT(*) FROM sys.configurations WHERE name = 'Ole Automation ' + 'Procedures' AND value_in_use = 1", "实例启用了 OLE 自动化过程", 50},
	}
	for _, q := range queries {
		source := "sqlcmd: " + q.name
		if output, ok := d.sqlcmd(source, q.sql); ok {
			d.countFinding(source, q.name, q.reason, q.score, output)
		}
	}
	d.mssqlJobs()
	d.mssqlAssemblies()
}

func (d *dbCheck) sqlcmd(source, sql string) (string, bool) {
	args := []string{"-S", mssqlAddress(runtime.GOOS), "-E", "-l", "3", "-b", "-X1", "-h", "-1", "-W", "-w", "4096",
		"-Q", "SET NOCOUNT ON; " + sql}
	return d.cli(source, mssqlClients(runtime.GOOS), args, []string{"SQLCMD"})
}

func mssqlAddress(goos string) string {
	if goos == "windows" {
		return "lpc:."
	}
	return "tcp:127.0.0.1"
}

func mssqlClients(goos string) []string {
	if goos == "windows" {
		return []string{"sqlcmd"}
	}
	return []string{"sqlcmd", "/opt/mssql-tools18/bin/sqlcmd", "/opt/mssql-tools/bin/sqlcmd"}
}

const mssqlPolicyJob = "syspolicy_purge_history"
const mssqlPolicyStep = "Erase Phantom System Health Records."
const mssqlPolicyCommand = `if ('$(ESCAPE_SQUOTE(INST))' -eq 'MSSQLSERVER') {$a = '\DEFAULT'} ELSE {$a = ''};
(Get-Item SQLSERVER:\SQLPolicy\$(ESCAPE_NONE(SRVR))$a).EraseSystemHealthPhantomRecords()`

func (d *dbCheck) mssqlJobs() {
	const source = "sqlcmd: SQL Agent Jobs"
	sql := fmt.Sprintf(`
SELECT TOP (%d) CONVERT(varchar(512), CONVERT(varbinary(256), j.name), 2)
    + ' ' + CONVERT(varchar(512), CONVERT(varbinary(256), s.step_name), 2)
    + ' ' + CONVERT(varchar(160), CONVERT(varbinary(80), CONVERT(nvarchar(40), s.subsystem)), 2)
    + ' ' + CASE WHEN j.name = '%s' AND s.step_name = '%s'
        AND s.subsystem = 'Power'+'Shell' AND DATALENGTH(s.command) BETWEEN 2 AND 1024
        THEN CONVERT(varchar(2048), CONVERT(varbinary(1024), s.command), 2) ELSE '-' END
FROM msdb.dbo.sysjobs j JOIN msdb.dbo.sysjobsteps s ON s.job_id = j.job_id
WHERE s.subsystem IN ('Cmd'+'Exec','Power'+'Shell','Active'+'Scripting')
    OR LOWER(s.command) LIKE '%%xp_'+'cmdshell%%' OR LOWER(s.command) LIKE '%%sp_'+'oacreate%%'
ORDER BY j.name, j.job_id, s.step_id;`, dbInventoryLimit+1, mssqlPolicyJob, mssqlPolicyStep)
	output, ok := d.sqlcmd(source, sql)
	if !ok {
		return
	}
	d.inventory(source, output, dbInventoryLimit, func(row string) bool {
		fields := strings.Fields(row)
		if len(fields) != 4 {
			return false
		}
		job, jobOK := dbUTF16HexText(fields[0])
		step, stepOK := dbUTF16HexText(fields[1])
		subsystem, subsystemOK := dbUTF16HexText(fields[2])
		if !jobOK || !stepOK || !subsystemOK {
			return false
		}
		if fields[3] != "-" {
			command, ok := dbUTF16HexText(fields[3])
			if !ok {
				return false
			}
			if job == mssqlPolicyJob && step == mssqlPolicyStep && strings.EqualFold(subsystem, "PowerShell") &&
				strings.EqualFold(strings.Join(strings.Fields(command), " "), strings.Join(strings.Fields(mssqlPolicyCommand), " ")) {
				return true
			}
		}
		d.finding(source, "SQL Agent Jobs", dbDisplay(job)+" / "+dbDisplay(step)+" ("+dbDisplay(subsystem)+")", 60)
		return true
	})
}

func (d *dbCheck) mssqlAssemblies() {
	const source = "sqlcmd: CLR Assemblies"
	sql := fmt.Sprintf(`
DECLARE @db sysname, @sql nvarchar(max), @limit int = %d;
DECLARE @results TABLE (permission_set tinyint, db sysname, name sysname, perm_desc nvarchar(60));
DECLARE databases CURSOR LOCAL FAST_FORWARD FOR SELECT name FROM sys.databases WHERE state = 0 ORDER BY name;
OPEN databases;
FETCH NEXT FROM databases INTO @db;
WHILE @@FETCH_STATUS = 0
BEGIN
    BEGIN TRY
        SET @sql = N'SELECT TOP (@limit) permission_set, @db, name, permission_set_desc
            FROM ' + QUOTENAME(@db) +
            N'.sys.assemblies WHERE is_user_defined = 1 AND permission_set IN (1,2,3) ORDER BY permission_set DESC, name;';
        INSERT INTO @results (permission_set, db, name, perm_desc)
            EXEC sys.sp_executesql @sql, N'@db sysname, @limit int', @db, @limit;
    END TRY
    BEGIN CATCH
        SELECT 'E ' + CONVERT(varchar(512), CONVERT(varbinary(256), @db), 2);
    END CATCH;
    FETCH NEXT FROM databases INTO @db;
END;
CLOSE databases;
DEALLOCATE databases;
SELECT TOP (@limit) 'A ' + CONVERT(varchar(512), CONVERT(varbinary(256), db), 2)
    + ' ' + CONVERT(varchar(512), CONVERT(varbinary(256), name), 2) + ' ' + perm_desc
FROM @results ORDER BY permission_set DESC, db, name;`, dbInventoryLimit+1)
	output, ok := d.sqlcmd(source, sql)
	if !ok {
		return
	}
	var rows []string
	for row := range strings.SplitSeq(output, "\n") {
		row = strings.TrimSpace(row)
		if db, ok := strings.CutPrefix(row, "E "); ok {
			if name, valid := dbUTF16HexText(db); valid {
				d.src.NoPermission(source+": "+dbDisplay(name), "无法读取在线数据库的程序集")
				continue
			}
		}
		rows = append(rows, row)
	}
	d.inventory(source, strings.Join(rows, "\n"), dbInventoryLimit, func(row string) bool {
		fields := strings.Fields(row)
		if len(fields) != 4 || fields[0] != "A" {
			return false
		}
		var score int
		switch fields[3] {
		case "SAFE_ACCESS", "SAFE":
			score = 35
		case "EXTERNAL_ACCESS", "UNSAFE_ACCESS", "UNSAFE":
			score = 60
		default:
			return false
		}
		db, dbOK := dbUTF16HexText(fields[1])
		assembly, assemblyOK := dbUTF16HexText(fields[2])
		if !dbOK || !assemblyOK {
			return false
		}
		d.finding(source, "CLR Assemblies", dbDisplay(db)+"."+dbDisplay(assembly)+" ("+fields[3]+")", score)
		return true
	})
}

var pgLogSignals = []dbSignal{
	dbSig(`\bcopy\b[^;]{0,500}\b(?:to|from)\s+program\b`, "COPY … PROGRAM", 65),
	dbSig(`\blanguage\s+["']?c\b`, "C 语言函数", 50),
	dbSig(`\blo_(?:import|export)\s*\(`, "大对象文件访问", 45),
	dbSig(`\bpg_execute_server_program\b`, "涉及服务端程序执行角色", 55),
}

var pgAuthFailure = regexp.MustCompile(`(?im)^.*\b(?:password authentication failed|no pg_hba\.conf entry|authentication failed for user)\b`)
var pgSuspiciousCommand = regexp.MustCompile(`(?i)(?:/(?:var/)?tmp/|/dev/shm/|\b(?:sh|bash|powershell|cmd\.exe|curl|wget|nc|python[23]?|perl)\b|[|;])`)

func collectPostgresCompromise(src model.SourceScope) []model.PersistenceItem {
	d := dbCheck{src: src, engine: "PostgreSQL"}
	d.pgFiles(
		append(dbEnvPaths("PGDATA", "postgresql.conf"), dbPaths([]string{"/etc/postgresql/*/*/postgresql.conf", "/var/lib/pgsql/data/postgresql.conf", "/var/lib/pgsql/*/data/postgresql.conf", "/var/lib/postgresql/*/*/postgresql.conf"},
			[]string{"ProgramFiles/PostgreSQL/*/data/postgresql.conf"})...),
		append(dbEnvPaths("PGDATA", "pg_hba.conf"), dbPaths([]string{"/etc/postgresql/*/*/pg_hba.conf", "/var/lib/pgsql/data/pg_hba.conf", "/var/lib/pgsql/*/data/pg_hba.conf", "/var/lib/postgresql/*/*/pg_hba.conf"},
			[]string{"ProgramFiles/PostgreSQL/*/data/pg_hba.conf"})...),
		append(dbEnvPaths("PGDATA", "log/*.log"), dbPaths([]string{"/var/log/postgresql/*.log", "/var/lib/pgsql/data/log/*.log", "/var/lib/pgsql/*/data/log/*.log"},
			[]string{"ProgramFiles/PostgreSQL/*/data/log/*.log"})...),
	)
	d.pgRuntime()
	return d.items
}

func (d *dbCheck) pgFiles(configs, hbas, logs []string) {
	var configuredHBA []string
	unusedHBA := make(map[string]bool)
	for _, path := range d.paths(configs) {
		text, ok := d.read(path, dbConfigLimit, false)
		if !ok {
			continue
		}
		cfg := dbKeyValues(text, false)
		configDir := filepath.Dir(path)
		dir := cfg["data_directory"]
		if dir == "" {
			dir = configDir
		} else {
			dir = dbLogPath(configDir, dir)
		}
		autoPath := filepath.Join(dir, "postgresql.auto.conf")
		var auto map[string]string
		if content, ok := d.read(autoPath, dbConfigLimit, false); ok {
			auto = dbKeyValues(content, false)
			for key, value := range auto {
				cfg[key] = value
			}
		}
		sourceFor := func(key string) string {
			if _, ok := auto[key]; ok {
				return autoPath
			}
			return path
		}
		if value := cfg["hba_file"]; value != "" {
			configuredHBA = append(configuredHBA, dbLogPath(dir, value))
		} else {
			configuredHBA = append(configuredHBA, filepath.Join(configDir, "pg_hba.conf"))
			if configDir != dir {
				unusedHBA[pgHBAPathKey(filepath.Join(dir, "pg_hba.conf"))] = true
			}
		}
		if value := cfg["log_directory"]; value != "" {
			logs = append(logs, filepath.Join(dbLogPath(dir, value), "*.log"), filepath.Join(dbLogPath(dir, value), "*.csv"))
		}
		if dbWildcard(cfg["listen_addresses"]) {
			d.finding(sourceFor("listen_addresses"), "监听全部地址", "listen_addresses 允许监听全部网络接口", 30)
		}
		unknownPreload := false
		pkglibdir := pgConfiguredLibDir(configDir)
		dynamicPath, configured := cfg["dynamic_library_path"]
		if !configured {
			dynamicPath = "$libdir"
		}
		for _, name := range pgPreloadNames(cfg["shared_preload_libraries"]) {
			if name != "" && !containsDBValue(strings.Fields("auto_explain pg_stat_statements pg_cron pg_hint_plan pg_prewarm pgaudit timescaledb citus"), name) {
				unknownPreload = true
			}
			d.pgPreloadLibrary(sourceFor("shared_preload_libraries"), name, pkglibdir, dynamicPath, dir)
		}
		if unknownPreload {
			d.finding(sourceFor("shared_preload_libraries"), "异常预加载库", "shared_preload_libraries 包含未识别库，需核验来源", 45)
		}
		for _, key := range []string{"archive_command", "restore_command"} {
			if pgSuspiciousCommand.MatchString(cfg[key]) {
				d.finding(sourceFor(key), "异常 "+key, "归档或恢复命令包含脚本执行、联网或临时目录特征", 45)
			}
		}
	}
	for _, path := range d.paths(hbas) {
		if !unusedHBA[pgHBAPathKey(path)] {
			configuredHBA = append(configuredHBA, path)
		}
	}
	d.hostBasedAuthFiles(configuredHBA, "pg_hba.conf")
	d.logs(logs, pgLogSignals, pgAuthFailure)
}

var pgHBAField = regexp.MustCompile(`(?:"(?:[^"]|"")*"|[^\s"#])+`)

const pgHBAIncludeDepth = 10

func pgHBAPathKey(path string) string {
	if absolute, err := filepath.Abs(path); err == nil {
		path = absolute
	}
	if runtime.GOOS == "windows" {
		path = strings.ToLower(path)
	}
	return path
}

func (d *dbCheck) hostBasedAuthFiles(paths []string, filename string) {
	active, seen := make(map[string]bool), make(map[string]bool)
	var walk func(path string, depth int)
	walk = func(path string, depth int) {
		path = filepath.Clean(path)
		if NonlocalPath(path) {
			d.src.NoPermission(filename+" include", "不读取网络或设备路径")
			return
		}
		key := pgHBAPathKey(path)
		if active[key] {
			d.src.HitLimit(path+" ("+strings.TrimSuffix(filename, ".conf")+" include)", depth, "检测到认证配置循环引用")
			return
		}
		if seen[key] {
			return
		}
		if depth > pgHBAIncludeDepth || len(seen) >= dbPathLimit {
			d.src.HitLimit(path+" ("+strings.TrimSuffix(filename, ".conf")+" include)", depth, "达到认证配置引用深度或数量上限")
			return
		}
		seen[key], active[key] = true, true
		defer delete(active, key)
		text, ok := d.read(path, dbConfigLimit, false)
		if !ok {
			return
		}
		d.hostBasedAuth(path, text, filename, func(kind, value string) {
			include := dbLogPath(filepath.Dir(path), value)
			if kind == "include_dir" {
				for _, name := range d.hostBasedAuthIncludeDir(include, filename) {
					walk(name, depth+1)
				}
			} else {
				walk(include, depth+1)
			}
		})
	}
	for _, path := range paths {
		walk(path, 0)
	}
}

func (d *dbCheck) hostBasedAuthIncludeDir(path, filename string) []string {
	if NonlocalPath(path) {
		d.src.NoPermission(filename+" include_dir", "不读取网络或设备路径")
		return nil
	}
	dir, err := os.Open(path)
	if err != nil {
		d.fileError(path, err)
		return nil
	}
	defer dir.Close()
	entries, err := dir.ReadDir(dbPathLimit + 1)
	if err != nil && err != io.EOF {
		d.fileError(path, err)
		return nil
	}
	var files []string
	for _, e := range entries[:min(len(entries), dbPathLimit)] {
		if name := e.Name(); !e.IsDir() && !strings.HasPrefix(name, ".") && strings.HasSuffix(name, ".conf") {
			files = append(files, filepath.Join(path, name))
		}
	}
	if len(entries) > dbPathLimit {
		d.src.HitLimit(path, len(files), "达到认证配置引用目录条目上限")
	} else {
		d.src.Read(path, len(files), "")
	}
	sort.Strings(files)
	return files
}

func (d *dbCheck) pgHBA(path, text string, include func(kind, value string)) {
	d.hostBasedAuth(path, text, "pg_hba.conf", include)
}

func (d *dbCheck) hostBasedAuth(path, text, filename string, include func(kind, value string)) {
	trust, broad := false, false
	for _, line := range strings.Split(text, "\n") {
		line = dbSetting(line)
		kind, value, _ := strings.Cut(strings.ReplaceAll(strings.TrimSpace(line), "\t", " "), " ")
		if value = dbSetting(value); include != nil && value != "" && containsDBValue([]string{"include", "include_if_exists", "include_dir"}, kind) {
			include(kind, value)
			continue
		}
		fields := pgHBAField.FindAllString(line, -1)
		if len(fields) < 5 || !containsDBValue(strings.Fields("host hostssl hostnossl hostgssenc hostnogssenc"), fields[0]) {
			continue
		}
		address, method := fields[3], fields[4]
		network, err := netip.ParsePrefix(address)
		open := address == "all" || err == nil && network.Bits() == 0
		loopback := err == nil && pgLoopbackPrefix(network)
		if len(fields) >= 6 {
			ip, ipErr := netip.ParseAddr(address)
			if mask, maskErr := netip.ParseAddr(fields[4]); ipErr == nil && maskErr == nil {
				open = mask.IsUnspecified()
				method = fields[5]
				ones, bits := net.IPMask(mask.AsSlice()).Size()
				loopback = bits == ip.BitLen() && pgLoopbackPrefix(netip.PrefixFrom(ip, ones))
			}
		}
		trust = trust || method == "trust" && !loopback
		broad = broad || open && method != "reject"
	}
	if trust {
		d.finding(path, filename+" 远程 trust", "主机连接允许无需认证的 trust 模式", 70)
	}
	if broad {
		d.finding(path, filename+" 允许全部地址", "存在匹配全部客户端地址的允许规则，需核验规则顺序及访问边界", 40)
	}
}

func pgLoopbackPrefix(prefix netip.Prefix) bool {
	addr := prefix.Addr()
	return addr.IsLoopback() && (addr.Is4() && prefix.Bits() >= 8 || addr.Is6() && prefix.Bits() == 128)
}

func (d *dbCheck) pgRuntime() {
	const dbSource = "psql: pg_database"
	limit := strconv.Itoa(dbInventoryLimit + 1)
	var databases []string
	maintenance := "postgres"
	listSQL := "SELECT encode(convert_to(datname,'UTF8'),'hex') FROM pg_catalog.pg_database WHERE NOT datistemplate AND datallowconn ORDER BY datname LIMIT " + limit
	listSource := dbSource
	output, ok := d.psql(listSource, maintenance, listSQL)
	if !ok {
		maintenance = "template1"
		listSource += " / template1"
		output, ok = d.psql(listSource, maintenance, listSQL)
	}
	if ok {
		d.inventory(listSource, output, dbInventoryLimit, func(row string) bool {
			name, ok := dbHexText(row)
			if !ok || name == "" {
				return false
			}
			databases = append(databases, name)
			return true
		})
	}
	const roles = "psql: 超级用户"
	if output, ok := d.psql(roles, maintenance, "SELECT COUNT(*) FROM pg_catalog.pg_roles WHERE rolsuper AND rolcanlogin AND rolname <> 'postgres'"); ok {
		d.countFinding(roles, "超级用户", "除默认账号外存在具备登录权限的超级用户", 45, output)
	}
	var pkglibdir string
	libdirChecked := false
	loadLibdir := func(db string) {
		if libdirChecked {
			return
		}
		libdirChecked = true
		const source = "psql: PKGLIBDIR"
		if value, ok := d.psql(source, db, "SELECT encode(convert_to(setting,'UTF8'),'hex') FROM pg_catalog.pg_config() WHERE name = 'PKGLIBDIR'"); ok {
			if name, valid := dbHexText(strings.TrimSpace(value)); valid && filepath.IsAbs(name) && !NonlocalPath(name) {
				pkglibdir = name
				d.src.Read(source, 1, "")
			} else {
				d.src.NoPermission(source, "客户端未返回可读取的 PKGLIBDIR")
			}
		}
	}
	const preloads = "psql: shared_preload_libraries"
	if value, ok := d.psql(preloads, maintenance, "SELECT encode(convert_to(current_setting('shared_preload_libraries'),'UTF8'),'hex')"); ok {
		if raw, valid := dbHexText(strings.TrimSpace(value)); valid {
			names := pgPreloadNames(raw)
			d.src.Read(preloads, len(names), "")
			var dynamicPath, dataDir string
			dynamicChecked, dataDirChecked := false, false
			for _, name := range names {
				loadLibdir(maintenance)
				if !pgLibraryExplicit(name) && !dynamicChecked {
					dynamicChecked = true
					const source = "psql: dynamic_library_path"
					if value, ok := d.psql(source, maintenance, "SHOW dynamic_library_path"); ok {
						dynamicPath = strings.TrimRight(value, "\r\n")
						d.src.Read(source, 1, "")
					}
				}
				if pgLibraryExplicit(name) && !filepath.IsAbs(name) && !strings.HasPrefix(name, "$libdir/") && !dataDirChecked {
					dataDirChecked = true
					const source = "psql: data_directory"
					if value, ok := d.psql(source, maintenance, "SHOW data_directory"); ok {
						dataDir = strings.TrimRight(value, "\r\n")
						d.src.Read(source, 1, "")
					}
				}
				d.pgPreloadLibrary(preloads, name, pkglibdir, dynamicPath, dataDir)
			}
		} else {
			d.src.NoPermission(preloads, "客户端未返回可读取的 shared_preload_libraries")
		}
	}
	const knownExtensions = "('plpgsql','pg_stat_statements','pgaudit','pgcrypto','uuid-ossp','hstore','postgis','citext','btree_gin','btree_gist','pg_trgm','unaccent','pg_cron')"
	for _, db := range databases {
		prefix := "psql: db:" + dbDisplay(db)
		source := prefix + " / C 语言函数"
		sql := "SELECT encode(convert_to(n.nspname || '.' || p.proname,'UTF8'),'hex'), " +
			"encode(convert_to(COALESCE(p.probin,''),'UTF8'),'hex') FROM pg_catalog.pg_proc p " +
			"JOIN pg_catalog.pg_language l ON l.oid = p.prolang JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace " +
			"WHERE l.lanname = 'c' AND p.oid >= 16384 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d " +
			"JOIN pg_catalog.pg_extension e ON d.refobjid = e.oid WHERE d.classid = 'pg_catalog.pg_proc'::regclass " +
			"AND d.refclassid = 'pg_catalog.pg_extension'::regclass AND d.objid = p.oid AND d.deptype = 'e' " +
			"AND e.extname IN " + knownExtensions + ") ORDER BY n.nspname, p.proname, p.oid LIMIT " + limit
		if output, ok := d.psql(source, db, sql); ok {
			d.inventory(source, output, dbInventoryLimit, func(row string) bool {
				function, library, found := strings.Cut(row, "\t")
				function, functionOK := dbHexText(function)
				library, libraryOK := dbHexText(library)
				if !found || !functionOK || function == "" || !libraryOK {
					return false
				}
				reason := "db:" + dbDisplay(db) + ":" + dbDisplay(function)
				if library != "" {
					reason += " → " + dbDisplay(library)
				}
				d.finding(source, "C 语言函数", reason, 65)
				if library != "" && !filepath.IsAbs(library) {
					loadLibdir(db)
				}
				d.pgLibrary(source, library, pkglibdir, "C 语言函数库")
				return true
			})
		}
		source = prefix + " / 非标准扩展"
		if output, ok := d.psql(source, db, "SELECT encode(convert_to(extname,'UTF8'),'hex') FROM pg_catalog.pg_extension WHERE extname NOT IN "+knownExtensions+" ORDER BY extname LIMIT "+limit); ok {
			d.inventory(source, output, dbInventoryLimit, func(row string) bool {
				name, ok := dbHexText(row)
				if !ok || name == "" {
					return false
				}
				d.finding(source, "非标准扩展", "db:"+dbDisplay(db)+":"+dbDisplay(name)+"，需核验来源", 35)
				return true
			})
		}
		d.pgKnownExtensionLibraries(prefix, db, knownExtensions, limit, func() string {
			loadLibdir(db)
			return pkglibdir
		})
	}
}

func (d *dbCheck) pgKnownExtensionLibraries(prefix, db, knownExtensions, limit string, libdir func() string) {
	source := prefix + " / 扩展库文件"
	sql := "SELECT DISTINCT encode(convert_to(e.extname,'UTF8'),'hex'), encode(convert_to(p.probin,'UTF8'),'hex') " +
		"FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_depend d ON d.refobjid = e.oid " +
		"JOIN pg_catalog.pg_proc p ON p.oid = d.objid JOIN pg_catalog.pg_language l ON l.oid = p.prolang " +
		"WHERE d.classid = 'pg_catalog.pg_proc'::regclass AND d.refclassid = 'pg_catalog.pg_extension'::regclass " +
		"AND d.deptype = 'e' AND l.lanname = 'c' AND p.probin IS NOT NULL AND e.extname IN " + knownExtensions +
		" ORDER BY 1, 2 LIMIT " + limit
	if output, ok := d.psql(source, db, sql); ok {
		d.inventory(source, output, dbInventoryLimit, func(row string) bool {
			extension, library, found := strings.Cut(row, "\t")
			extension, extOK := dbHexText(extension)
			library, libOK := dbHexText(library)
			if !found || !extOK || extension == "" || !libOK || library == "" {
				return false
			}
			dir := libdir()
			path := pgLibraryPath(library, dir)
			if path == "" {
				if dir != "" {
					d.finding(source, "异常扩展库", dbDisplay(extension+": "+library)+"：库引用无法在 PKGLIBDIR 内安全解析", 65)
				}
				return true
			}
			if NonlocalPath(path) {
				d.finding(source, "异常扩展库", dbDisplay(extension+": "+path)+"：不读取网络或设备路径", 65)
				return true
			}
			evidence := d.inspectLibrary(path, false)
			resolved, err := filepath.EvalSymlinks(path)
			reason := ""
			switch {
			case dir != "" && (!pgLibraryWithin(dir, path) || (err == nil && !pgLibraryWithin(pgResolvedDir(dir), resolved))):
				reason = "库路径位于 PKGLIBDIR 外"
			case os.IsNotExist(err):
				reason = "未找到扩展库文件"
			case evidence.status.Suspicious():
				reason = "扩展库软件包完整性异常"
			case evidence.suspicious:
				reason = "库格式或内容命中可疑特征"
			}
			if reason != "" {
				if evidence.detail != "" {
					reason += "；" + evidence.detail
				}
				d.finding(source, "异常扩展库", dbDisplay(extension+": "+path)+"："+reason, 65)
			}
			return true
		})
	}
}

func pgResolvedDir(dir string) string {
	if path, err := filepath.EvalSymlinks(dir); err == nil {
		return path
	}
	return dir
}

func pgLibraryWithin(dir, path string) bool {
	relative, err := filepath.Rel(dir, path)
	return err == nil && filepath.IsLocal(relative)
}

func (d *dbCheck) psql(source, database, sql string) (string, bool) {
	replacer := strings.NewReplacer(`\`, `\\`, "'", `\'`)
	args := []string{"-X", "-w", "-A", "-t", "-q", "-F", "\t", "-d", "dbname='" + replacer.Replace(database) + "'", "-c", sql}
	if runtime.GOOS == "windows" {
		args = append(args, "-h", "127.0.0.1")
	}
	return d.cli(source, []string{"psql"}, args, []string{"PG"})
}

func pgLibraryPath(library, pkglibdir string) string {
	if library == "" {
		return ""
	}
	path := library
	if !filepath.IsAbs(path) {
		if pkglibdir == "" {
			return ""
		}
		path = strings.TrimPrefix(path, "$libdir/")
		if !filepath.IsLocal(path) {
			return ""
		}
		path = filepath.Join(pkglibdir, path)
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".so", ".dll", ".dylib":
	default:
		if runtime.GOOS == "windows" {
			path += ".dll"
		} else {
			path += ".so"
		}
	}
	return path
}

func pgPreloadNames(value string) []string {
	var names []string
	for entry := range strings.SplitSeq(value, ",") {
		if name := strings.Trim(strings.TrimSpace(entry), `"'`); name != "" {
			names = append(names, name)
		}
	}
	return names
}

func pgConfiguredLibDir(configDir string) string {
	if runtime.GOOS != "linux" {
		return ""
	}
	parent := filepath.Dir(configDir)
	version := filepath.Base(parent)
	if strings.Trim(version, "0123456789.") != "" || version == "." {
		return ""
	}
	switch filepath.Dir(parent) {
	case "/etc/postgresql", "/var/lib/postgresql":
		return filepath.Join("/usr/lib/postgresql", version, "lib")
	case "/var/lib/pgsql":
		return filepath.Join("/usr/pgsql-"+version, "lib")
	}
	return ""
}

func (d *dbCheck) pgLibrary(source, library, pkglibdir, name string) {
	if library == "" {
		return
	}
	path := pgLibraryPath(library, pkglibdir)
	if path == "" {
		d.src.NoPermission("PostgreSQL 库路径: "+dbDisplay(library), "无法安全解析库文件路径或未取得 PKGLIBDIR")
		return
	}
	d.pgInspectLibrary(source, path, name, "")
}

func pgLibraryExplicit(name string) bool {
	return filepath.IsAbs(name) || strings.ContainsRune(name, '/') || (runtime.GOOS == "windows" && strings.ContainsRune(name, '\\'))
}

func (d *dbCheck) pgPreloadLibrary(source, library, pkglibdir, dynamicPath, dataDir string) {
	var candidates []string
	incomplete := false
	if pgLibraryExplicit(library) {
		switch {
		case strings.HasPrefix(library, "$libdir/"):
			if pkglibdir != "" {
				candidates = append(candidates, filepath.Join(pkglibdir, strings.TrimPrefix(library, "$libdir/")))
			}
		case filepath.IsAbs(library):
			candidates = append(candidates, library)
		case filepath.IsAbs(dataDir):
			candidates = append(candidates, filepath.Join(dataDir, library))
		}
	} else {
		for _, dir := range filepath.SplitList(dynamicPath) {
			if dir == "$libdir" || strings.HasPrefix(dir, "$libdir/") {
				if pkglibdir == "" {
					incomplete = true
					break
				}
				dir = filepath.Join(pkglibdir, strings.TrimPrefix(strings.TrimPrefix(dir, "$libdir"), "/"))
			}
			if !filepath.IsAbs(dir) {
				incomplete = true
				break
			}
			candidates = append(candidates, filepath.Join(dir, library))
		}
	}
	suffix := ".so"
	if runtime.GOOS == "windows" {
		suffix = ".dll"
	}
	if incomplete {
		d.src.NoPermission(d.engine+" 动态库搜索路径: "+dbDisplay(library), "部分路径无法安全解析")
	}
	for _, path := range candidates {
		candidates = append(candidates, path+suffix)
	}
	for _, path := range candidates {
		if NonlocalPath(path) {
			d.src.NoPermission(d.engine+" 库路径: "+dbDisplay(path), "不读取网络或设备路径")
			d.finding(source, "预加载库完整性异常", dbDisplay(path)+"：不读取网络或设备路径", 65)
			return
		}
		fi, err := os.Stat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			shared.RecordIntegrityError(d.src, path, err)
			return
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		outside := ""
		resolved, err := filepath.EvalSymlinks(path)
		if pkglibdir != "" && (!pgLibraryWithin(pkglibdir, path) || (err == nil && !pgLibraryWithin(pgResolvedDir(pkglibdir), resolved))) {
			outside = "库路径位于 PKGLIBDIR 外"
		}
		d.pgInspectLibrary(source, path, "预加载库", outside)
		return
	}
	d.src.NoPermission(d.engine+" 库路径: "+dbDisplay(library), "未能从动态库搜索路径解析预加载库")
}

func (d *dbCheck) pgInspectLibrary(source, path, name, outside string) {
	evidence := d.inspectLibrary(path, false)
	score := 25
	if evidence.suspicious || dbSuspiciousLibraryPath(path) || outside != "" {
		score = 65
		if (evidence.status.Suspicious() || outside != "") && name == "预加载库" {
			name = "预加载库完整性异常"
		}
	} else if evidence.detail == "" || evidence.status == shared.PkgVerified {
		return
	}
	reason := dbDisplay(path)
	if outside != "" {
		reason += "；" + outside
	}
	if evidence.detail != "" {
		reason += "；" + evidence.detail
	}
	d.finding(source, name, reason, score)
}

var mongoLogSignals = []dbSignal{
	dbSig(`\$where\b`, "$where", 35),
	dbSig(`\$(?:eval|function)\b|["']eval["']\s*:`, "服务端 JavaScript", 45),
	dbSig(`\bmapreduce\b`, "mapReduce", 30),
}

var mongoAuthFailure = regexp.MustCompile(`(?im)^.*\b(?:authentication failed|failed to authenticate|authenticationfailed|sasl authentication failed)\b`)

func collectMongoCompromise(src model.SourceScope) []model.PersistenceItem {
	d := dbCheck{src: src, engine: "MongoDB"}
	d.mongoFiles(
		dbPaths([]string{"/etc/mongod.conf", "/etc/mongodb.conf", "/usr/local/etc/mongod.conf"},
			[]string{"ProgramFiles/MongoDB/Server/*/bin/mongod.cfg", "ProgramFiles/MongoDB/Server/*/bin/mongod.conf", "ProgramData/MongoDB/mongod.cfg"}),
		dbPaths([]string{"/var/log/mongodb/mongod.log", "/var/log/mongodb/mongodb.log"},
			[]string{"ProgramFiles/MongoDB/Server/*/log/mongod.log", "ProgramData/MongoDB/log/mongod.log"}),
	)
	return d.items
}

func (d *dbCheck) mongoFiles(configs, logs []string) {
	for _, path := range d.paths(configs) {
		text, ok := d.read(path, dbConfigLimit, false)
		if !ok {
			continue
		}
		cfg := mongoDBSettings(text)
		if (dbWildcard(cfg["net.bindip"]) || strings.EqualFold(cfg["net.bindipall"], "true")) &&
			!strings.EqualFold(cfg["security.authorization"], "enabled") && cfg["security.keyfile"] == "" &&
			!strings.EqualFold(cfg["auth"], "true") {
			d.finding(path, "疑似未授权暴露", "配置监听全部网络接口且未发现已启用的鉴权设置", 70)
		}
		if log := cfg["systemlog.path"]; log != "" {
			logs = append(logs, dbLogPath(filepath.Dir(path), log))
		}
	}
	d.logs(logs, mongoLogSignals, mongoAuthFailure)
}

func mongoDBSettings(text string) map[string]string {
	cfg := make(map[string]string)
	section := ""
	for _, line := range strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n") {
		value := dbSetting(line)
		if value == "" {
			continue
		}
		if legacy := mongoLegacySetting(value); legacy != "" {
			section = ""
			_, v, _ := strings.Cut(value, "=")
			cfg[legacy] = dbSetting(v)
			continue
		}
		key, setting, ok := strings.Cut(value, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		setting = dbSetting(setting)
		if len(line) == len(strings.TrimLeft(line, " \t")) {
			section = key
			if flow := strings.TrimSpace(setting); strings.HasPrefix(flow, "{") && strings.HasSuffix(flow, "}") {
				for _, field := range strings.Split(flow[1:len(flow)-1], ",") {
					if k, v, ok := strings.Cut(field, ":"); ok {
						cfg[section+"."+strings.ToLower(dbSetting(k))] = dbSetting(v)
					}
				}
			}
		} else if section != "" {
			cfg[section+"."+key] = setting
		}
	}
	return cfg
}

func mongoLegacySetting(line string) string {
	key, _, ok := strings.Cut(line, "=")
	if !ok {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "bind_ip":
		return "net.bindip"
	case "logpath":
		return "systemlog.path"
	case "auth":
		return "auth"
	default:
		return ""
	}
}

var oracleLogSignals = []dbSignal{
	oracleSignal(`[d]bms_scheduler`, "DBMS_SCHEDULER", 40),
	oracleSignal(`[u]tl_file`, "UTL_FILE", 40),
	oracleSignal(`[u]tl_http`, "UTL_HTTP", 35),
	oracleSignal(`[d]bms_java|java[[:space:]]+source`, "Oracle JVM 操作", 45),
	dbSig(`(^|[^[:alnum:]_$#])grant[[:space:]]+(([[:alnum:]_$#]+|"[^";]+")[[:space:]]*,[[:space:]]*)*("dba"|dba)([[:space:],;]|$)`, "GRANT DBA", 55),
}

func oracleSignal(pattern, name string, score int) dbSignal {
	return dbSig(`(^|[^[:alnum:]_])(`+pattern+`)([^[:alnum:]_]|$)`, name, score)
}

var oracleAuthFailure = regexp.MustCompile(`(?im)^.*\bora-01017\b`)
var oracleAdminRestricted = regexp.MustCompile(`(?im)^\s*admin_restrictions(?:_[a-z0-9_$#.-]+)?\s*=\s*["']?off\b`)
var oracleAdminEnabled = regexp.MustCompile(`(?im)^\s*admin_restrictions(?:_[a-z0-9_$#.-]+)?\s*=\s*["']?on\b`)
var oracleExternalAuth = regexp.MustCompile(`(?im)^\s*sqlnet\.authentication_services\s*=\s*\([^)]*\b(all|nts)\b[^)]*\)`)
var oracleLogDir = regexp.MustCompile(`(?im)^\s*(?:log_directory|audit_file_dest)(?:_[a-z0-9_$#.-]+)?\s*=\s*([^\r\n]+)`)

func collectOracleCompromise(src model.SourceScope) []model.PersistenceItem {
	d := dbCheck{src: src, engine: "Oracle"}
	configs := dbPaths([]string{"/etc/oracle/listener.ora", "/etc/oracle/sqlnet.ora", "/opt/oracle/product/*/*/network/admin/*.ora", "/u01/app/oracle/product/*/*/network/admin/*.ora"},
		[]string{"SystemDrive/app/*/product/*/*/network/admin/*.ora", "ProgramFiles/Oracle/*/network/admin/*.ora"})
	logs := dbPaths([]string{"/opt/oracle/diag/rdbms/*/*/trace/alert*.log", "/opt/oracle/diag/tnslsnr/*/*/trace/*.log", "/opt/oracle/admin/*/adump/*.aud", "/u01/app/oracle/diag/rdbms/*/*/trace/alert*.log", "/u01/app/oracle/diag/tnslsnr/*/*/trace/*.log", "/u01/app/oracle/admin/*/adump/*.aud"},
		[]string{"SystemDrive/app/*/diag/rdbms/*/*/trace/alert*.log", "SystemDrive/app/*/diag/tnslsnr/*/*/trace/*.log", "SystemDrive/app/*/admin/*/adump/*.aud"})
	for _, hints := range []struct {
		env     string
		configs []string
		logs    []string
	}{
		{"TNS_ADMIN", []string{"listener.ora", "sqlnet.ora"}, nil},
		{"ORACLE_HOME", []string{"network/admin/listener.ora", "network/admin/sqlnet.ora"}, []string{"network/log/listener.log", "rdbms/audit/*.aud"}},
		{"ORACLE_BASE", nil, []string{"diag/rdbms/*/*/trace/alert*.log", "diag/tnslsnr/*/*/trace/*.log", "admin/*/adump/*.aud"}},
	} {
		configs = append(configs, dbEnvPaths(hints.env, hints.configs...)...)
		logs = append(logs, dbEnvPaths(hints.env, hints.logs...)...)
	}
	d.oracleFiles(configs, logs)
	d.oracleRuntimeIfAvailable(dbPaths([]string{"/opt/oracle", "/u01/app/oracle"},
		[]string{"SystemDrive/app/*/product", "ProgramFiles/Oracle"}))
	return d.items
}

func (d *dbCheck) oracleRuntimeIfAvailable(serverPaths []string) {
	names := []string{"sqlplus"}
	if home := os.Getenv("ORACLE_HOME"); filepath.IsAbs(home) && !NonlocalPath(home) {
		names = append(names, filepath.Join(home, "bin", "sqlplus"))
	}
	for _, name := range names {
		if _, err := exec.LookPath(name); !errors.Is(err, exec.ErrNotFound) && !errors.Is(err, os.ErrNotExist) {
			d.oracleRuntime(names)
			return
		}
	}
	for _, key := range []string{"ORACLE_HOME", "ORACLE_BASE", "TNS_ADMIN"} {
		if os.Getenv(key) != "" {
			d.oracleRuntime(names)
			return
		}
	}
	for _, path := range serverPaths {
		if matches, _ := filepath.Glob(path); len(matches) != 0 {
			d.oracleRuntime(names)
			return
		}
	}
	d.src.NotFound("sqlplus CLI", "未发现本地 Oracle 服务")
}

func (d *dbCheck) oracleRuntime(names []string) {
	const source = "sqlplus CLI: UNIFIED_AUDIT_TRAIL"
	const rowPrefix = "GUARDIAN_ORACLE_AUDIT|"
	var columns strings.Builder
	columns.WriteString("SELECT COUNT(*) || '|' || NVL(SUM(CASE WHEN RETURN_CODE = 1017 THEN 1 ELSE 0 END),0)")
	for _, sig := range oracleLogSignals {
		pattern := strings.TrimPrefix(sig.pattern.String(), "(?i)")
		fmt.Fprintf(&columns, " || '|' || NVL(SUM(CASE WHEN REGEXP_LIKE(OBJECT_NAME,'%[1]s','i') OR REGEXP_LIKE(ACTION_NAME,'%[1]s','i') OR REGEXP_LIKE(SQL_TEXT,'%[1]s','i') THEN 1 ELSE 0 END),0)", pattern)
	}
	script := fmt.Sprintf(`WHENEVER OSERROR EXIT FAILURE
WHENEVER SQLERROR EXIT FAILURE
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 TRIMSPOOL ON DEFINE OFF
SET SERVEROUTPUT ON
DECLARE
    audit_view VARCHAR2(32) := 'UNIFIED_AUDIT_TRAIL';
    counts VARCHAR2(256);
BEGIN
    IF SYS_CONTEXT('USERENV','CON_ID') = '1' THEN
        audit_view := 'CDB_UNIFIED_AUDIT_TRAIL';
    END IF;
    EXECUTE IMMEDIATE q'~%s FROM (SELECT RETURN_CODE, OBJECT_NAME, ACTION_NAME, SQL_TEXT FROM ~' ||
        audit_view || ' ORDER BY EVENT_TIMESTAMP_UTC DESC FETCH FIRST %d ROWS ONLY)' INTO counts;
    DBMS_OUTPUT.PUT_LINE('%s' || counts);
END;
/
EXIT
`, columns.String(), dbAuthWindow, rowPrefix)
	output, ok := d.cliInput(source, names, []string{"-S", "-L", "-R", "3", "/", "as", "sysdba"},
		[]string{"TWO_TASK", "LOCAL", "SQLPATH", "ORACLE_PATH"}, script, "", nil)
	if !ok {
		return
	}
	var row string
	for line := range strings.SplitSeq(output, "\n") {
		if value, found := strings.CutPrefix(line, rowPrefix); found {
			row = strings.TrimSpace(value)
			break
		}
	}
	counts, ok := d.aggregateCounts(source, strings.Split(row, "|"), 1+len(oracleLogSignals))
	if !ok {
		return
	}
	d.src.Read(source, counts[0], "最近最多 200 条统一审计记录；CDB 根包含可见 PDB")
	if counts[1] >= dbAuthThreshold {
		d.finding(source, "集中认证失败", fmt.Sprintf("最近 %d 条审计记录中有 %d 条 ORA-01017", counts[0], counts[1]), 40)
	}
	for i, sig := range oracleLogSignals {
		if n := counts[i+2]; n > 0 {
			d.finding(source, sig.name, fmt.Sprintf("统一审计存在相关操作记录（%d 条），需核验上下文", n), sig.score)
		}
	}
}

func (d *dbCheck) oracleFiles(configs, logs []string) {
	for _, path := range d.paths(configs) {
		base := strings.ToLower(filepath.Base(path))
		if base != "listener.ora" && base != "sqlnet.ora" {
			continue
		}
		text, ok := d.read(path, dbConfigLimit, false)
		if !ok {
			continue
		}
		if base == "listener.ora" && (oracleAdminRestricted.MatchString(text) ||
			strings.Contains(strings.ToUpper(text), "(DESCRIPTION") && !oracleAdminEnabled.MatchString(text)) {
			d.finding(path, "监听器管理限制未开启", "未发现监听器启用 ADMIN_RESTRICTIONS，需核查运行时管理权限", 40)
		}
		if match := oracleExternalAuth.FindStringSubmatch(text); base == "sqlnet.ora" && match != nil {
			d.finding(path, "启用外部认证服务", "SQLNET.AUTHENTICATION_SERVICES 允许外部认证，需核对配置是否符合预期", 25)
		}
		for _, match := range oracleLogDir.FindAllStringSubmatch(text, -1) {
			if dir := dbSetting(match[1]); dir != "" {
				logs = append(logs, filepath.Join(dbLogPath(filepath.Dir(path), dir), "*.log"), filepath.Join(dbLogPath(filepath.Dir(path), dir), "*.aud"))
			}
		}
	}
	d.logs(logs, oracleLogSignals, oracleAuthFailure)
}
