package collector

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type redisDBConfig struct {
	bind, protected, dir, filename string
	password, acl                  bool
}

func collectRedisCompromise(src SourceScope) []PersistenceItem {
	d := dbCheck{src: src, engine: "Redis"}
	d.redisFiles(dbPaths([]string{"/etc/redis/redis.conf", "/etc/redis.conf", "/etc/redis/*.conf", "/usr/local/etc/redis.conf"},
		[]string{"ProgramFiles/Redis/redis.windows.conf", "ProgramFiles/Redis/redis.windows-service.conf", "ProgramData/Redis/*.conf", "SystemDrive/Redis/redis.windows.conf"}))
	d.redisRuntime()
	return d.items
}

func (d *dbCheck) redisFiles(patterns []string) {
	for _, path := range d.paths(patterns) {
		text, ok := d.read(path, dbConfigLimit, false)
		if !ok {
			continue
		}
		var cfg redisDBConfig
		var modules []string
		for _, line := range strings.Split(text, "\n") {
			key, value, _ := strings.Cut(strings.ReplaceAll(strings.TrimSpace(line), "\t", " "), " ")
			value = dbSetting(value)
			switch strings.ToLower(key) {
			case "bind":
				cfg.bind = value
			case "protected-mode":
				cfg.protected = value
			case "requirepass":
				cfg.password = value != ""
			case "dir":
				cfg.dir = value
			case "dbfilename":
				cfg.filename = value
			case "aclfile":
				if value == "" {
					continue
				}
				if acl, ok := d.read(dbLogPath(filepath.Dir(path), value), dbConfigLimit, false); ok {
					for _, rule := range strings.Split(acl, "\n") {
						if fields := strings.Fields(rule); len(fields) > 2 && fields[0] == "user" && fields[1] == "default" {
							cfg.acl = redisACLProtected(fields[2:])
						}
					}
				}
			case "user":
				if fields := strings.Fields(value); len(fields) > 1 && fields[0] == "default" {
					cfg.acl = redisACLProtected(fields[1:])
				}
			case "slaveof", "replicaof":
				if value != "" && !strings.EqualFold(value, "no one") {
					d.finding(path, "配置了上游复制", "存在复制目标，需核验主节点是否为已授权实例", 35)
				}
			case "loadmodule":
				if parts := redisModuleFile.FindStringSubmatch(value); parts != nil {
					if len(modules) == dbInventoryLimit {
						d.src.HitLimit(path+" / loadmodule", len(modules), "达到 Redis 模块条目上限")
						continue
					}
					modules = append(modules, parts[1]+parts[2]+parts[3])
				}
			}
		}
		dir := dbLogPath(filepath.Dir(path), cfg.dir)
		if dir == "" {
			dir = filepath.Dir(path)
		}
		if !filepath.IsAbs(dir) {
			if absolute, err := filepath.Abs(dir); err == nil {
				dir = absolute
			}
		}
		for _, module := range modules {
			d.redisModule(path, module, dir)
		}
		d.redisSettings(path, cfg, 0)
	}
}

func redisACLProtected(rules []string) bool {
	disabled, hasPassword := false, false
	for _, rule := range rules {
		switch {
		case rule == "off":
			disabled = true
		case rule == "on":
			disabled = false
		case rule == "nopass" || rule == "resetpass":
			hasPassword = false
		case strings.HasPrefix(rule, ">") || strings.HasPrefix(rule, "#"):
			hasPassword = true
		}
	}
	return disabled || hasPassword
}

func dbSlashPath(value string) string {
	return strings.ToLower(strings.ReplaceAll(value, "\\", "/"))
}

func (d *dbCheck) redisSettings(source string, cfg redisDBConfig, major int) {
	if !cfg.password && !cfg.acl {
		wildcard := dbWildcard(cfg.bind)
		protectionDisabled := strings.EqualFold(cfg.protected, "no")
		switch {
		case protectionDisabled && (wildcard || cfg.bind == "") || wildcard && major > 0 && major < 7:
			d.finding(source, "疑似未授权暴露", "监听配置允许非本机连接，未发现默认用户口令限制", 70)
		case wildcard && major == 0:
			d.finding(source, "监听全部地址（需核验 Redis 版本）", "未发现默认用户口令限制；旧版 Redis 的显式 bind 可能绕过保护模式", 30)
		}
	}
	dir := "/" + strings.Trim(dbSlashPath(cfg.dir), "/") + "/"
	for _, part := range []string{"/.ssh/", "/etc/cron", "/var/spool/cron", "/var/www/", "/usr/share/nginx/html/", "/inetpub/wwwroot/", "/htdocs/"} {
		if strings.Contains(dir, part) {
			d.finding(source, "异常持久化目录", "Redis dir 指向 SSH、计划任务或 Web 目录", 70)
			break
		}
	}
	name := filepath.Base(dbSlashPath(cfg.filename))
	if name == "authorized_keys" || name == "root" ||
		containsDBValue([]string{".php", ".jsp", ".asp", ".aspx", ".sh"}, filepath.Ext(name)) {
		d.finding(source, "异常快照文件名", "Redis dbfilename 与 SSH、计划任务或脚本文件特征匹配", 70)
	}
}

var redisModuleFile = regexp.MustCompile(`(?i)^\s*(?:"([^"]+\.(?:so|dll))"|'([^']+\.(?:so|dll))'|(\S+\.(?:so|dll)))(?:\s|$)`)

func (d *dbCheck) redisModule(source, module, dir string) {
	path := module
	var detail string
	var suspicious bool
	if strings.EqualFold(filepath.Ext(path), ".so") || strings.EqualFold(filepath.Ext(path), ".dll") {
		if !filepath.IsAbs(path) && filepath.VolumeName(path) == "" && !strings.HasPrefix(filepath.ToSlash(path), "/") &&
			filepath.IsAbs(dir) && !dbNonlocalPath(dir) {
			path = filepath.Join(dir, path)
		}
		detail, suspicious = d.inspectLibrary(path, true)
	}
	base := filepath.Base(dbSlashPath(module))
	name, score := "已加载 MODULE", 25
	if suspicious || dbSuspiciousLibraryPath(path) || strings.Contains(base, "system") ||
		strings.Contains(base, "evil") || strings.Contains(base, "exp.") || strings.Contains(base, "cmd") {
		name, score = "可疑 MODULE", 70
	}
	reason := "外部模块库：" + dbDisplay(path) + "，需核验来源和用途"
	if detail != "" {
		reason += "；" + detail
	}
	d.finding(source, name, reason, score)
}

func (d *dbCheck) redisRuntime() {
	names := []string{"redis-cli"}
	drop := []string{"REDISCLI_"}
	base := []string{"-h", "127.0.0.1", "-p", "6379", "--raw"}
	var cfg redisDBConfig
	fields := []struct {
		key string
		dst *string
	}{
		{"bind", &cfg.bind}, {"protected-mode", &cfg.protected},
		{"dir", &cfg.dir}, {"dbfilename", &cfg.filename}, {"requirepass", nil},
	}
	complete := true
	for _, field := range fields {
		source := "redis-cli: CONFIG GET " + field.key
		output, ok := d.cli(source, names, append(base, "CONFIG", "GET", field.key), drop)
		if !ok {
			complete = false
			continue
		}
		key, value, _ := strings.Cut(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
		if key != field.key {
			d.src.NoPermission(source, "客户端未返回所请求的配置项")
			complete = false
			continue
		}
		d.src.Read(source, 1, "")
		if field.dst == nil {
			cfg.password = strings.TrimSuffix(value, "\n") != ""
		} else {
			*field.dst = strings.TrimSpace(value)
		}
	}
	if complete {
		major := 0
		if dbWildcard(cfg.bind) && !cfg.password && !strings.EqualFold(cfg.protected, "no") {
			const source = "redis-cli: INFO server"
			if output, ok := d.cli(source, names, append(base, "INFO", "server"), drop); ok {
				version, _, _ := strings.Cut(redisInfo(output)["redis_version"], ".")
				major, _ = strconv.Atoi(version)
				if major > 0 {
					d.src.Read(source, 1, "")
				} else {
					d.src.NoPermission(source, "客户端未返回可识别的 Redis 版本")
				}
			}
		}
		d.redisSettings("redis-cli: CONFIG GET", cfg, major)
	}
	source := "redis-cli: INFO replication"
	if output, ok := d.cli(source, names, append(base, "INFO", "replication"), drop); ok {
		properties := redisInfo(output)
		if properties["role"] == "" {
			d.src.NoPermission(source, "客户端未返回实例复制角色")
		} else {
			d.src.Read(source, 1, "")
		}
		if (properties["role"] == "slave" || properties["role"] == "replica") && properties["master_host"] != "" {
			d.finding(source, "运行中实例存在上游复制", "运行时可见复制主节点，需核验其是否已授权", 35)
		}
	}
	source = "redis-cli: MODULE LIST"
	address := []string{"-h", "127.0.0.1", "-p", "6379"}
	if output, ok := d.cliWithFallback(source, names, append(address, "--json", "MODULE", "LIST"), drop,
		"--json", append(address, "--csv", "MODULE", "LIST")); ok {
		modules, valid := redisModuleList(output)
		if !valid {
			d.src.NoPermission(source, "客户端返回了无法识别的模块列表")
			return
		}
		if len(modules) > dbInventoryLimit {
			d.src.HitLimit(source, dbInventoryLimit, "达到 Redis 模块条目上限")
			modules = modules[:dbInventoryLimit]
		} else {
			d.src.Read(source, len(modules), "")
		}
		for _, info := range modules {
			if info.Path != "" {
				d.redisModule(source, info.Path, cfg.dir)
			} else if info.Name != "" {
				d.redisModule(source, info.Name, "")
			}
		}
	}
}

func redisInfo(output string) map[string]string {
	values := make(map[string]string)
	for line := range strings.SplitSeq(output, "\n") {
		if key, value, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
			values[key] = value
		}
	}
	return values
}

type redisModuleMetadata struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

var redisCSVModule = regexp.MustCompile(`(?:^|,)"name",("(?:[^"\\]|\\.)*"),"ver",[0-9]+(?:,"path",("(?:[^"\\]|\\.)*"))?`)

func redisModuleList(output string) ([]redisModuleMetadata, bool) {
	output = strings.TrimSpace(output)
	if output == "" {
		return nil, true
	}
	var raw []json.RawMessage
	if json.Unmarshal([]byte(output), &raw) == nil {
		modules := make([]redisModuleMetadata, 0, len(raw))
		for _, module := range raw {
			modules = append(modules, redisModuleInfo(module))
		}
		return modules, true
	}
	var modules []redisModuleMetadata
	for _, match := range redisCSVModule.FindAllStringSubmatch(output, -1) {
		name, err := strconv.Unquote(match[1])
		if err != nil {
			continue
		}
		path, _ := strconv.Unquote(match[2])
		modules = append(modules, redisModuleMetadata{Name: name, Path: path})
	}
	return modules, len(modules) > 0
}

func redisModuleInfo(raw json.RawMessage) redisModuleMetadata {
	var info redisModuleMetadata
	if json.Unmarshal(raw, &info) == nil {
		return info
	}
	var fields []json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return redisModuleMetadata{}
	}
	for i := 0; i+1 < len(fields); i += 2 {
		var key string
		if json.Unmarshal(fields[i], &key) != nil {
			continue
		}
		switch key {
		case "name":
			_ = json.Unmarshal(fields[i+1], &info.Name)
		case "path":
			_ = json.Unmarshal(fields[i+1], &info.Path)
		}
	}
	return info
}
