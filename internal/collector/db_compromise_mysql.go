package collector

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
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

func collectMySQLCompromise(src SourceScope) []PersistenceItem {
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
	authentication_kerberos_client authentication_ldap_sasl_client authentication_oci_client authentication_webauthn_client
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
	drop := []string{"MYSQL_", "MARIADB_"}
	queries := []struct {
		source, query, reason string
		score                 int
	}{
		{"mysql.func", "SELECT COUNT(*) FROM mysql.func", "存在注册的可加载 UDF，需核验库来源", 55},
		{"information_schema.EVENTS", "SELECT COUNT(*) FROM information_schema.EVENTS WHERE LOWER(EVENT_DEFINITION) REGEXP '[s]ys_exec|[s]ys_eval|outfile|dumpfile|load_file|grant[[:space:]]+all'", "事件定义命中高风险操作关键词，需核验实际语义", 60},
		{"information_schema.TRIGGERS", "SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE LOWER(ACTION_STATEMENT) REGEXP '[s]ys_exec|[s]ys_eval|outfile|dumpfile|load_file|grant[[:space:]]+all'", "触发器定义命中高风险操作关键词，需核验实际语义", 60},
		{"mysql.user", "SELECT COUNT(*) FROM mysql.user WHERE Host = '%' AND (Super_priv = 'Y' OR File_priv = 'Y' OR Grant_priv = 'Y')", "存在不限制客户端主机的高权限用户", 55},
	}
	for _, q := range queries {
		source := "mysql CLI: " + q.source
		output, ok := d.cli(source, mysqlClients, append(args, "--execute="+q.query), drop)
		if !ok {
			continue
		}
		d.countFinding(source, q.source, q.reason, q.score, output)
	}
}
