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
	"slices"
	"strconv"
	"strings"

	"guardian/model"
)

var mysqlLogSignals = []dbSignal{
	dbSig(`\binto\s+outfile\b`, "INTO OUTFILE", 50),
	dbSig(`\binto\s+dumpfile\b`, "INTO DUMPFILE", 60),
	dbSig(`\bcreate\s+(?:aggregate\s+)?function\b[^;]{0,500}\bsoname\b`, "CREATE FUNCTION … SONAME", 70),
	dbSig(`\bload_file\s*\(`, "LOAD_FILE", 40),
	dbSig(`\bsys_(?:eval|exec)\b`, "sys_eval/sys_exec", 70),
	dbSig(`\bgrant\s+all\b`, "GRANT ALL", 40),
	dbSig(`\bcreate\s+(?:definer\s*=\s*\S+\s+)?event\b`, "CREATE EVENT", 35),
	dbSig(`\bcreate\s+(?:definer\s*=\s*\S+\s+)?trigger\b`, "CREATE TRIGGER", 35),
}

var mysqlAuthFailure = regexp.MustCompile(`(?im)^.*\baccess denied for user\b`)

var mysqlClients = []string{"mysql", "mariadb"}

func collectMySQLCompromise(src model.SourceScope) []model.PersistenceItem {
	d := dbCheck{src: src, engine: "MySQL/MariaDB"}
	d.mysqlFiles(
		dbPaths([]string{"/etc/my.cnf", "/etc/mysql/my.cnf", "/etc/mysql/mysql.conf.d/*.cnf", "/etc/mysql/mariadb.conf.d/*.cnf", "/etc/mysql/conf.d/*.cnf", "/etc/my.cnf.d/*.cnf"},
			[]string{"WINDIR/my.ini", "SystemDrive/my.ini", "ProgramData/MySQL/*/my.ini", "ProgramFiles/MySQL/*/my.ini", "ProgramFiles/MariaDB*/data/my.ini"}),
		dbPaths([]string{"/usr/lib/mysql/plugin", "/usr/lib64/mysql/plugin", "/usr/lib/*/mariadb*/plugin", "/usr/lib64/mariadb/plugin"},
			[]string{"ProgramFiles/MySQL/*/lib/plugin", "ProgramFiles/MariaDB*/lib/plugin"}),
		dbPaths([]string{"/var/log/mysql/error.log", "/var/log/mysql/mysql.log", "/var/log/mysql/mysql-slow.log", "/var/log/mariadb/mariadb.log", "/var/lib/mysql/*.err", "/var/lib/mysql/*-slow.log", "/var/lib/mysql/*.log"},
			[]string{"ProgramData/MySQL/*/Data/*.err", "ProgramData/MySQL/*/Data/*.log", "ProgramFiles/MariaDB*/data/*.err", "ProgramFiles/MariaDB*/data/*.log"}),
	)
	d.mysqlRuntimeIfAvailable(dbPaths(
		[]string{"/run/mysqld/mysqld.sock", "/tmp/mysql.sock", "/var/lib/mysql"},
		[]string{"ProgramData/MySQL", "ProgramFiles/MariaDB*/data"},
	))
	if runtime.GOOS == "linux" {
		d.mysqlJournal()
	}
	return d.items
}

func (d *dbCheck) mysqlRuntimeIfAvailable(serverPaths []string) {
	for _, name := range mysqlClients {
		if _, err := exec.LookPath(name); !errors.Is(err, exec.ErrNotFound) {
			d.mysqlRuntime()
			return
		}
	}
	for _, path := range serverPaths {
		matches, err := filepath.Glob(path)
		if err == nil && len(matches) > 0 {
			d.mysqlRuntime()
			return
		}
	}
	d.src.NotFound("mysql CLI", "未发现本地 MySQL/MariaDB 服务")
}

func (d *dbCheck) mysqlJournal() {
	const source = "journalctl: mysql / mysqld / mariadb"
	output, ok := d.cli(source, []string{"journalctl"},
		[]string{"--system", "-u", "mysql.service", "-u", "mysqld.service", "-u", "mariadb.service", "--no-pager", "-n", "500", "-o", "cat"}, nil)
	content := strings.TrimRight(output, "\r\n")
	if ok {
		lines := 0
		if content != "" {
			lines = strings.Count(content, "\n") + 1
		}
		d.src.Read(source, lines, "最近最多 500 条系统服务日志")
	}
	d.matchDBLog(source, content, mysqlLogSignals, mysqlAuthFailure)
}

func (d *dbCheck) mysqlFiles(configs, plugins, logs []string) {
	var settings []map[string]string
	datadir := "/var/lib/mysql"
	basedir := ""
	if runtime.GOOS == "windows" {
		datadir = ""
	}
	for _, path := range d.paths(configs) {
		text, ok := d.read(path, dbConfigLimit, false)
		if !ok {
			continue
		}
		cfg := dbKeyValues(text, true)
		settings = append(settings, cfg)
		if cfg["datadir"] != "" {
			datadir = cfg["datadir"]
		}
		if cfg["basedir"] != "" {
			basedir = cfg["basedir"]
		}
		if value, found := cfg["secure_file_priv"]; found && value == "" {
			d.finding(path, "secure_file_priv 为空", "未通过 secure_file_priv 限制服务端文件读写目录", 50)
		}
		if dbWildcard(cfg["bind_address"]) {
			d.finding(path, "监听全部地址", "bind-address 允许监听全部网络接口，需核查访问控制", 30)
		}
	}
	for _, cfg := range settings {
		dir := cfg["datadir"]
		if dir == "" {
			dir = datadir
		}
		if value := cfg["plugin_dir"]; value != "" {
			pluginBase := basedir
			if pluginBase == "" {
				pluginBase = dir
			}
			plugins = append(plugins, dbLogPath(pluginBase, value))
		}
		for _, key := range []string{"general_log_file", "slow_query_log_file", "log_error"} {
			if !strings.EqualFold(cfg[key], "stderr") {
				logs = append(logs, dbLogPath(dir, cfg[key]))
			}
		}
		if dir != "" {
			for _, flag := range []string{"general_log", "slow_query_log"} {
				enabled := strings.ToLower(cfg[flag])
				if (enabled == "on" || enabled == "1" || enabled == "yes" || enabled == "true") && cfg[flag+"_file"] == "" {
					pattern := "*.log"
					if flag == "slow_query_log" {
						pattern = "*-slow.log"
					}
					logs = append(logs, filepath.Join(dir, pattern))
				}
			}
			logs = append(logs, filepath.Join(dir, "*.err"))
		}
	}
	for _, path := range d.paths(plugins) {
		d.mysqlPlugins(path)
	}
	d.logs(logs, mysqlLogSignals, mysqlAuthFailure)
}

var mysqlStandardPlugins = strings.Fields(`
	adt_null audit_log auth_ed25519 auth_gssapi auth_gssapi_client auth_pam auth_pam_v1 auth_socket
	authentication_fido authentication_kerberos authentication_ldap_sasl authentication_ldap_simple
	authentication_oci authentication_openid_connect authentication_webauthn caching_sha2_password
	authentication_fido_client authentication_kerberos_client authentication_ldap_sasl_client authentication_oci_client authentication_webauthn_client
	auth_mysql_sha2 disks handlersocket locales mysql_clear_password password_reuse_check query_cache_info sha256_password type_mysql_json
	ddl_rewriter locking_service rewrite_example rewriter
	component_audit_api_message_emit component_keyring_file component_keyring_encrypted_file component_keyring_oci
	component_log_filter_dragnet component_log_sink_json
	component_log_sink_syseventlog component_mysqlbackup component_query_attributes component_reference_cache component_validate_password
	client_ed25519 connection_control daemon_example debug_key_management dialog file_key_management
	group_replication ha_archive ha_blackhole ha_connect ha_example ha_federated ha_federatedx ha_innodb
	ha_mroonga ha_myisam ha_myrocks ha_partition ha_rocksdb ha_sphinx ha_spider innodb_engine
	keyring_aws keyring_encrypted_file keyring_file keyring_hashicorp keyring_okv keyring_udf
	libmemcached functions_murmur metadata_lock_info mypluglib mysql_clone mysql_no_login mysqlx
	mysql_native_password mysqlx_cache_cleaner mysqlx_protocol_tracer pfs_example qa_auth_client
	qa_auth_interface qa_auth_server query_response_time replicate_rewrite_db semisync_master
	semisync_replica semisync_slave semisync_source server_audit simple_password_check sql_errlog
	udf_example validate_password wsrep_info pam_user_map pam_user_map_v1 version_token
	provider_bzip2 provider_lz4 provider_lzma provider_lzo provider_snappy
`)

func (d *dbCheck) mysqlPlugins(path string) {
	f, err := os.Open(path)
	if err != nil {
		d.fileError(path, err)
		return
	}
	defer f.Close()
	const limit = 512
	entries, err := f.ReadDir(limit + 1)
	if err != nil && err != io.EOF {
		d.fileError(path, err)
		return
	}
	if len(entries) > limit {
		d.src.HitLimit(path, limit, "达到插件目录条目数上限")
		entries = entries[:limit]
	} else {
		d.src.Read(path, len(entries), "")
	}
	for _, entry := range entries {
		name := strings.ToLower(entry.Name())
		ext := filepath.Ext(name)
		if entry.IsDir() || (ext != ".so" && ext != ".dll") {
			continue
		}
		base := strings.TrimSuffix(name, ext)
		if containsDBValue(mysqlStandardPlugins, base) {
			continue
		}
		location := filepath.Join(path, entry.Name())
		if strings.Contains(base, "udf") || strings.Contains(base, "raptor") || strings.Contains(base, "cmd") || strings.Contains(base, "evil") {
			d.finding(location, "可疑 UDF 库", "插件目录内库名命中可疑 UDF 命名特征", 65)
		} else {
			d.finding(location, "非标准插件库", "插件目录包含未识别的库，需核验来源与用途", 35)
		}
	}
}

func containsDBValue(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

func (d *dbCheck) mysqlRuntime() {
	args := []string{"--no-defaults", "--batch", "--skip-column-names", "--connect-timeout=3"}
	if runtime.GOOS == "windows" {
		args = append(args, "--protocol=TCP", "--host=127.0.0.1")
	} else {
		args = append(args, "--protocol=SOCKET", "--host=localhost")
	}
	query := func(source, sql string) (string, bool) {
		return d.cli(source, mysqlClients, append(args, "--execute="+sql), []string{"MYSQL_", "MARIADB_"})
	}
	d.mysqlErrorLog(query)
	const udfSource = "mysql CLI: mysql.func"
	limit := strconv.Itoa(dbInventoryLimit + 1)
	if output, ok := query(udfSource, "SELECT HEX(name), HEX(dl) FROM mysql.func ORDER BY name LIMIT "+limit); ok {
		d.inventory(udfSource, output, dbInventoryLimit, func(row string) bool {
			name, library, _ := strings.Cut(row, "\t")
			name, nameOK := dbHexText(name)
			library, libraryOK := dbHexText(library)
			if !nameOK || !libraryOK || name == "" || library == "" {
				return false
			}
			d.finding(udfSource, "mysql.func", "注册的可加载 UDF："+dbDisplay(name)+" → "+dbDisplay(library), 55)
			return true
		})
	}
	queries := []struct {
		source, query, reason string
		score                 int
	}{
		{"information_schema.EVENTS", "SELECT COUNT(*) FROM information_schema.EVENTS WHERE LOWER(EVENT_DEFINITION) REGEXP '[s]ys_exec|[s]ys_eval|outfile|dumpfile|load_file|grant[[:space:]]+all'", "事件定义命中高风险操作关键词，需核验实际语义", 60},
		{"information_schema.TRIGGERS", "SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE LOWER(ACTION_STATEMENT) REGEXP '[s]ys_exec|[s]ys_eval|outfile|dumpfile|load_file|grant[[:space:]]+all'", "触发器定义命中高风险操作关键词，需核验实际语义", 60},
	}
	for _, q := range queries {
		source := "mysql CLI: " + q.source
		output, ok := query(source, q.query)
		if !ok {
			continue
		}
		d.countFinding(source, q.source, q.reason, q.score, output)
	}
	const userSource = "mysql CLI: mysql.user"
	const remote = " WHERE LOWER(Host) NOT IN ('localhost','::1') AND Host NOT REGEXP '^127([.][0-9]{1,3}){3}$'"
	const users = "SELECT HEX(CONCAT(User, '@', Host)), Super_priv, File_priv, Grant_priv FROM mysql.user " +
		remote + " AND (Super_priv = 'Y' OR File_priv = 'Y' OR Grant_priv = 'Y')"
	if lockFilter, ok := d.mysqlAccountLockFilter(query); ok {
		if output, ok := query(userSource, users+lockFilter+" ORDER BY User, Host LIMIT "+limit); ok {
			d.inventory(userSource, output, dbInventoryLimit, func(row string) bool {
				fields := strings.Split(row, "\t")
				if len(fields) != 4 {
					return false
				}
				account, ok := dbHexText(fields[0])
				if !ok || account == "" {
					return false
				}
				var privileges []string
				for i, value := range fields[1:] {
					switch value {
					case "Y":
						privileges = append(privileges, []string{"SUPER", "FILE", "GRANT"}[i])
					case "N":
					default:
						return false
					}
				}
				if len(privileges) == 0 {
					return false
				}
				d.finding(userSource, "mysql.user", "可从非本机连接的高权限账号："+dbDisplay(account)+"（"+strings.Join(privileges, ", ")+"）", 55)
				return true
			})
		}
		d.mysqlEffectivePrivileges(query, remote+lockFilter, limit)
	}
	const settings = "mysql CLI: secure_file_priv / log_output"
	// MariaDB 用 NULL 表示未配置目录；MySQL 用 NULL 禁止相关文件操作。
	const runtimeSettings = "SELECT CASE WHEN @@secure_file_priv IS NULL AND VERSION() LIKE '%MariaDB%' " +
		"THEN '' ELSE COALESCE(HEX(@@secure_file_priv),'NULL') END, @@log_output"
	if output, ok := query(settings, runtimeSettings); ok {
		filePriv, logOutput, valid := strings.Cut(strings.TrimRight(output, "\r\n"), "\t")
		if _, ok := dbHexText(filePriv); !valid || (!ok && filePriv != "NULL") || logOutput == "" {
			d.src.NoPermission(settings, "数据库客户端返回了无法识别的运行时设置")
			return
		}
		d.src.Read(settings, 2, "")
		if filePriv == "" {
			d.finding(settings, "secure_file_priv 为空", "运行时未通过 secure_file_priv 限制服务端文件读写目录", 50)
		}
		for option := range strings.SplitSeq(logOutput, ",") {
			if strings.EqualFold(strings.TrimSpace(option), "TABLE") {
				d.mysqlTableLogs(query)
				break
			}
		}
	}
}

func (d *dbCheck) mysqlEffectivePrivileges(query func(string, string) (string, bool), accountFilter, limit string) {
	const metadata = "mysql CLI: privilege catalogs"
	const sql = "SELECT COUNT(CASE WHEN TABLE_NAME='global_grants' THEN 1 END), " +
		"COUNT(CASE WHEN TABLE_NAME='role_edges' THEN 1 END), COUNT(CASE WHEN TABLE_NAME='roles_mapping' THEN 1 END) " +
		"FROM information_schema.TABLES WHERE TABLE_SCHEMA='mysql' AND TABLE_NAME IN ('global_grants','role_edges','roles_mapping')"
	output, ok := query(metadata, sql)
	if !ok {
		return
	}
	flags := strings.Fields(output)
	if len(flags) != 3 || slices.ContainsFunc(flags, func(flag string) bool { return flag != "0" && flag != "1" }) {
		d.src.NoPermission(metadata, "数据库客户端返回了无法识别的权限目录元数据")
		return
	}
	global, roles, mariaRoles := flags[0] == "1", flags[1] == "1", flags[2] == "1"
	d.src.Read(metadata, strings.Count(strings.Join(flags, ""), "1"), "")
	if !global && !roles && !mariaRoles {
		return
	}
	const dynamic = "('SYSTEM_USER','ROLE_ADMIN','BINLOG_ADMIN','CONNECTION_ADMIN','AUDIT_ADMIN','SET_USER_ID'," +
		"'SET_ANY_DEFINER','ALLOW_NONEXISTENT_DEFINER','SESSION_VARIABLES_ADMIN','SYSTEM_VARIABLES_ADMIN'," +
		"'PERSIST_RO_VARIABLES_ADMIN','BACKUP_ADMIN','CLONE_ADMIN','ENCRYPTION_KEY_ADMIN','GROUP_REPLICATION_ADMIN'," +
		"'REPLICATION_SLAVE_ADMIN','REPLICATION_APPLIER')"
	const seed = "SELECT User, Host, CAST('SUPER' AS CHAR(64)) AS privilege_name FROM mysql.user WHERE Super_priv='Y'" +
		" UNION ALL SELECT User, Host, 'FILE' FROM mysql.user WHERE File_priv='Y'" +
		" UNION ALL SELECT User, Host, 'GRANT' FROM mysql.user WHERE Grant_priv='Y'"
	var grants []string
	if global {
		grants = append(grants, "SELECT User, Host, PRIV AS privilege_name FROM mysql.global_grants WHERE PRIV IN "+dynamic)
	}
	if roles || mariaRoles {
		grants = append(grants, seed)
	}
	cte := "WITH RECURSIVE privileged AS (" + strings.Join(grants, " UNION ALL ") + "), "
	if roles || mariaRoles {
		edges := "SELECT FROM_USER, FROM_HOST, TO_USER, TO_HOST FROM mysql.role_edges"
		if !roles {
			edges = "SELECT Role, CAST('' AS CHAR(255)), User, Host FROM mysql.roles_mapping"
		}
		cte += "edges (role_user, role_host, account_user, account_host) AS (" + edges + "), "
		cte += "effective (User, Host, privilege_name) AS (" +
			"SELECT e.account_user, e.account_host, p.privilege_name FROM privileged p JOIN edges e ON e.role_user=p.User AND e.role_host=p.Host" +
			" UNION DISTINCT SELECT e.account_user, e.account_host, p.privilege_name FROM effective p JOIN edges e ON e.role_user=p.User AND e.role_host=p.Host), "
	}
	var evidence []string
	if global {
		evidence = append(evidence, "SELECT User, Host, privilege_name, 'direct' AS origin FROM privileged WHERE privilege_name NOT IN ('SUPER','FILE','GRANT')")
	}
	if roles || mariaRoles {
		evidence = append(evidence, "SELECT User, Host, privilege_name, 'role' AS origin FROM effective")
	}
	statement := cte + "evidence AS (" + strings.Join(evidence, " UNION ALL ") + ") " +
		"SELECT DISTINCT HEX(CONCAT(a.User,'@',a.Host)), p.privilege_name, p.origin FROM " +
		"(SELECT User,Host FROM mysql.user" + accountFilter + ") a JOIN evidence p ON p.User=a.User AND p.Host=a.Host" +
		" ORDER BY 1, 2, 3 LIMIT " + limit
	const source = "mysql CLI: dynamic and role privileges"
	if output, ok := query(source, statement); ok {
		d.inventory(source, output, dbInventoryLimit, func(row string) bool {
			fields := strings.Split(row, "\t")
			if len(fields) != 3 || fields[1] == "" {
				return false
			}
			account, valid := dbHexText(fields[0])
			if !valid || account == "" {
				return false
			}
			kind := "动态权限"
			switch fields[2] {
			case "role":
				kind = "角色授予的权限"
			case "direct":
			default:
				return false
			}
			d.finding(source, "高权限账号", dbDisplay(account)+"（"+kind+"："+dbDisplay(fields[1])+"）", 55)
			return true
		})
	}
}

func (d *dbCheck) mysqlAccountLockFilter(query func(string, string) (string, bool)) (string, bool) {
	const source = "mysql CLI: account lock metadata"
	const sql = "SELECT CASE " +
		"WHEN EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA='mysql' AND TABLE_NAME='user' AND COLUMN_NAME='account_locked') THEN 'column' " +
		"WHEN VERSION() LIKE '%MariaDB%' AND EXISTS (SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA='mysql' AND TABLE_NAME='global_priv') THEN 'mariadb' " +
		"WHEN EXISTS (SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA='mysql' AND TABLE_NAME='user' AND COLUMN_NAME='is_role') THEN 'roles_only' " +
		"ELSE 'unavailable' END"
	output, ok := query(source, sql)
	if !ok {
		return "", false
	}
	switch strings.TrimSpace(output) {
	case "column":
		d.src.Read(source, 1, "")
		return " AND account_locked <> 'Y'", true
	case "mariadb":
		d.src.Read(source, 1, "")
		return " AND is_role <> 'Y' AND NOT EXISTS (SELECT 1 FROM mysql.global_priv g WHERE g.User = mysql.user.User AND g.Host = mysql.user.Host " +
			"AND JSON_UNQUOTE(JSON_EXTRACT(g.Priv, '$.account_locked')) = 'true')", true
	case "roles_only":
		d.src.Read(source, 1, "当前版本未提供账号锁定字段")
		return " AND is_role <> 'Y'", true
	case "unavailable":
		d.src.Read(source, 0, "当前版本未提供账号锁定字段")
		return "", true
	default:
		d.src.NoPermission(source, "数据库客户端返回了无法识别的账号锁定元数据")
		return "", false
	}
}

const mysqlTableLogLimit = 200

const mysqlErrorLogSource = "mysql CLI: performance_schema.error_log"

func (d *dbCheck) mysqlErrorLog(query func(string, string) (string, bool)) {
	var columns strings.Builder
	columns.WriteString("SELECT COUNT(*), COALESCE(SUM(LOWER(DATA) LIKE '%access denied for user%'),0)")
	for _, sig := range mysqlLogSignals {
		fmt.Fprintf(&columns, ", COALESCE(SUM(REGEXP_LIKE(DATA, CONVERT(0x%x USING utf8mb4), 'i')),0)", strings.TrimPrefix(sig.pattern.String(), "(?i)"))
	}
	sql := fmt.Sprintf("%s FROM (SELECT DATA FROM performance_schema.error_log ORDER BY LOGGED DESC LIMIT %d) AS sample",
		columns.String(), dbAuthWindow)
	output, ok := query(mysqlErrorLogSource, sql)
	if !ok {
		return
	}
	counts, ok := d.aggregateCounts(mysqlErrorLogSource, strings.Fields(output), 1+len(mysqlLogSignals))
	if !ok {
		return
	}
	d.src.Read(mysqlErrorLogSource, counts[0], "最近最多 200 条错误日志记录")
	if counts[1] >= dbAuthThreshold {
		d.finding(mysqlErrorLogSource, "集中认证失败", fmt.Sprintf("最近 %d 条错误日志中有 %d 条认证失败记录", counts[0], counts[1]), 40)
	}
	for i, sig := range mysqlLogSignals {
		if n := counts[i+2]; n > 0 {
			d.finding(mysqlErrorLogSource, sig.name, fmt.Sprintf("错误日志存在相关操作记录（%d 条），需核验上下文", n), sig.score)
		}
	}
}

var mysqlTableLogSignals = []struct {
	pattern, name string
	score         int
}{
	{"into[[:space:]]+out[f]ile", "INTO OUTFILE", 50},
	{"into[[:space:]]+dump[f]ile", "INTO DUMPFILE", 60},
	{"create[[:space:]]+(aggregate[[:space:]]+)?func[t]ion[^;]{0,500}son[a]me", "CREATE FUNCTION … SONAME", 70},
	{"lo[a]d_file[[:space:]]*[(]", "LOAD_FILE", 40},
	{"[s]ys_(eval|exec)", "sys_eval/sys_exec", 70},
	{"grant[[:space:]]+a[l]l", "GRANT ALL", 40},
	{"create[[:space:]]+(definer[[:space:]]*=[[:space:]]*[^[:space:]]+[[:space:]]+)?e[v]ent", "CREATE EVENT", 35},
	{"create[[:space:]]+(definer[[:space:]]*=[[:space:]]*[^[:space:]]+[[:space:]]+)?tr[i]gger", "CREATE TRIGGER", 35},
}

func (d *dbCheck) mysqlTableLogs(query func(string, string) (string, bool)) {
	var columns strings.Builder
	columns.WriteString("SELECT COUNT(*)")
	for _, sig := range mysqlTableLogSignals {
		fmt.Fprintf(&columns, ", COALESCE(SUM(LOWER(stmt) REGEXP '%s'),0)", sig.pattern)
	}
	for _, table := range []struct{ name, column string }{
		{"mysql.general_log", "argument"}, {"mysql.slow_log", "sql_text"},
	} {
		source := "mysql CLI: " + table.name
		// 将匹配留在服务端，不把可能含凭据的 SQL 文本带入取证报告。
		sql := fmt.Sprintf("%s FROM (SELECT CONVERT(%s USING utf8mb4) AS stmt FROM %s LIMIT %d) AS sample",
			columns.String(), table.column, table.name, mysqlTableLogLimit)
		output, ok := query(source, sql)
		if !ok {
			continue
		}
		fields := strings.Split(strings.TrimRight(output, "\r\n"), "\t")
		counts := make([]int, len(fields))
		valid := len(fields) == 1+len(mysqlTableLogSignals)
		for i, field := range fields {
			count, err := strconv.Atoi(field)
			counts[i] = count
			valid = valid && err == nil && count >= 0 && count <= counts[0] && count <= mysqlTableLogLimit
		}
		if !valid {
			d.src.NoPermission(source, "数据库客户端返回了无法识别的日志统计")
			continue
		}
		d.src.Read(source, counts[0], "抽查最多 200 条日志记录（不保证时间顺序）")
		for i, sig := range mysqlTableLogSignals {
			if n := counts[i+1]; n > 0 {
				d.finding(source, sig.name, fmt.Sprintf("表日志存在相关操作记录（%d 条），需核验上下文", n), sig.score)
			}
		}
	}
}
