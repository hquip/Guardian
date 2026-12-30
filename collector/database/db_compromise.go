package database

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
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
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	Part             = "数据库安全排查"
	dbConfigLimit    = 1 << 20
	dbLogLimit       = 2 << 20
	dbPathLimit      = 64
	dbCLILimit       = 64 << 10
	dbAuthThreshold  = 10
	dbAuthWindow     = 200
	dbInventoryLimit = 32
)

type dbCheck struct {
	src            model.SourceScope
	engine         string
	items          []model.PersistenceItem
	libraries      map[string]dbLibraryEvidence
	verify         shared.PkgFileVerifier
	mssqlInstalled bool
}

// CollectDatabaseCompromise 检查本地数据库配置、日志及可读的运行时元数据。
func CollectDatabaseCompromise() []model.PersistenceItem {
	src := shared.SourceFor(model.DimPersistence, Part)
	var items []model.PersistenceItem
	for _, check := range []func(model.SourceScope) []model.PersistenceItem{
		collectMySQLCompromise, collectRedisCompromise, collectMSSQLCompromise,
		collectPostgresCompromise, collectMongoCompromise, collectOracleCompromise,
		collectDamengCompromise, collectKingbaseCompromise,
	} {
		items = append(items, check(src)...)
	}
	return items
}

func (d *dbCheck) finding(source, name, reason string, score int) {
	var r shared.RiskAccumulator
	r.Add(score, reason)
	level, score, reasons := r.Result()
	d.items = append(d.items, model.PersistenceItem{
		Category: Part, Name: d.engine + " " + name, Location: source,
		RiskLevel: level, RiskScore: score, RiskReasons: reasons,
	})
}

func dbPaths(linux, windows []string) []string {
	if runtime.GOOS != "windows" {
		return linux
	}
	var paths []string
	for _, path := range windows {
		i := strings.IndexByte(path, '/')
		if i < 0 {
			continue
		}
		paths = append(paths, dbEnvPaths(path[:i], path[i+1:])...)
	}
	return paths
}

func dbEnvPaths(key string, paths ...string) []string {
	root := os.Getenv(key)
	if root == "" {
		return nil
	}
	for i, path := range paths {
		paths[i] = filepath.Join(root+string(filepath.Separator), filepath.FromSlash(path))
	}
	return paths
}

func (d *dbCheck) fileError(path string, err error) {
	if !d.src.RecordFileErr(path, err, "无法读取数据库来源") {
		d.src.NoPermission(path, "数据库来源读取失败")
	}
}

func (d *dbCheck) paths(patterns []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, pattern := range patterns {
		if pattern == "" {
			continue
		}
		if NonlocalPath(pattern) {
			d.src.NoPermission(d.engine+" 文件发现", "不读取网络或设备路径")
			continue
		}
		matches := []string{pattern}
		if strings.ContainsAny(pattern, "*?[") {
			matches, _ = filepath.Glob(pattern)
			if len(matches) == 0 {
				d.src.NotFound(pattern, "未发现匹配的数据库来源")
			}
		}
		for _, path := range matches {
			path = filepath.Clean(path)
			if seen[path] {
				continue
			}
			if len(out) == dbPathLimit {
				d.src.HitLimit(d.engine+" 文件发现", len(out), "达到数据库来源路径数上限")
				return out
			}
			seen[path] = true
			out = append(out, path)
		}
	}
	return out
}

func NonlocalPath(path string) bool {
	return runtime.GOOS == "windows" && strings.HasPrefix(dbSlashPath(path), "//")
}

func (d *dbCheck) read(path string, limit int64, tail bool) (string, bool) {
	if NonlocalPath(path) {
		d.src.NoPermission(d.engine+" 文件读取", "不读取网络或设备路径")
		return "", false
	}
	st, err := os.Stat(path)
	if err != nil {
		d.fileError(path, err)
		return "", false
	}
	if !st.Mode().IsRegular() {
		d.src.NoPermission(path, "不是可读取的常规文件")
		return "", false
	}
	f, err := os.Open(path)
	if err != nil {
		d.fileError(path, err)
		return "", false
	}
	defer f.Close()
	var bom [2]byte
	_, _ = f.ReadAt(bom[:], 0)
	utf16LE := bom == [2]byte{0xff, 0xfe}
	utf16BE := bom == [2]byte{0xfe, 0xff}
	start := int64(0)
	extra := int64(0)
	if tail && st.Size() > limit {
		start = st.Size() - limit
		extra = 1
		if utf16LE || utf16BE {
			start = max(start&^1, 2)
			extra = 2
		}
		// 从前一个字节起读，以区分恰好在行首与从行中截断。
		if _, err = f.Seek(start-extra, io.SeekStart); err != nil {
			d.fileError(path, err)
			return "", false
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+max(extra, 1)))
	if err != nil {
		d.fileError(path, err)
		return "", false
	}
	hit := start > 0 || int64(len(b)) > limit
	if hit {
		d.src.HitLimit(path, len(b), "达到数据库文件读取字节上限")
	} else {
		d.src.Read(path, len(b), "")
	}
	if start == 0 && int64(len(b)) > limit {
		b = b[:limit]
	}
	if (utf16LE || utf16BE) && len(b) >= 2 {
		if start == 0 {
			b = b[2:]
		}
		units := make([]uint16, len(b)/2)
		for i := range units {
			a, b := b[2*i], b[2*i+1]
			if utf16LE {
				a, b = b, a
			}
			units[i] = uint16(a)<<8 | uint16(b)
		}
		b = []byte(string(utf16.Decode(units)))
	}
	if hit {
		if start > 0 {
			if i := bytes.IndexByte(b, '\n'); i >= 0 {
				return string(b[i+1:]), true
			}
			return "", true
		}
		if i := bytes.LastIndexByte(b, '\n'); i >= 0 {
			return string(b[:i+1]), true
		}
		return "", true
	}
	return string(b), true
}

func dbLogPath(dir, value string) string {
	if value == "" || filepath.IsAbs(value) {
		return value
	}
	return filepath.Join(dir, value)
}

func dbSetting(s string) string {
	var quote rune
	for i, c := range s {
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case (c == '#' || c == ';') && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t'):
			s = s[:i]
			goto trimmed
		}
	}
trimmed:
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[0] == s[len(s)-1] {
		return s[1 : len(s)-1]
	}
	return s
}

func dbKeyValues(text string, mysql bool) map[string]string {
	values := make(map[string]string)
	server := true
	for _, line := range strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.ContainsRune("#;", rune(line[0])) {
			continue
		}
		if mysql && strings.HasPrefix(line, "[") {
			group, _, _ := strings.Cut(strings.ToLower(line[1:]), "]")
			server = group == "server" || group == "client-server" ||
				strings.HasPrefix(group, "mysqld") || strings.HasPrefix(group, "mariadb")
			continue
		}
		if !server {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if found {
			key = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(key)), "-", "_")
			values[key] = dbSetting(value)
		} else if mysql && containsDBValue([]string{"general_log", "slow_query_log"}, strings.ReplaceAll(strings.ToLower(line), "-", "_")) {
			values[strings.ReplaceAll(strings.ToLower(line), "-", "_")] = "on"
		}
	}
	return values
}

func dbWildcard(value string) bool {
	for _, field := range strings.Fields(strings.ReplaceAll(value, ",", " ")) {
		switch strings.TrimPrefix(field, "-") {
		case "0.0.0.0", "::", "[::]", "*":
			return true
		}
	}
	return false
}

type dbSignal struct {
	pattern *regexp.Regexp
	name    string
	score   int
}

func dbSig(pattern, name string, score int) dbSignal {
	return dbSignal{regexp.MustCompile("(?i)" + pattern), name, score}
}

func (d *dbCheck) logs(patterns []string, signals []dbSignal, auth *regexp.Regexp) {
	for _, path := range d.paths(patterns) {
		content, ok := d.read(path, dbLogLimit, true)
		if !ok {
			continue
		}
		d.matchDBLog(path, content, signals, auth)
	}
}

func (d *dbCheck) matchDBLog(source, content string, signals []dbSignal, auth *regexp.Regexp) {
	for _, s := range signals {
		if s.pattern.MatchString(content) {
			d.finding(source, s.name, "日志存在相关操作记录，需结合业务与审计上下文确认", s.score)
		}
	}
	if auth != nil && dbAuthBurst(content, auth) {
		d.finding(source, "集中认证失败", fmt.Sprintf("连续 %d 行日志内至少有 %d 条认证失败记录", dbAuthWindow, dbAuthThreshold), 40)
	}
}

func dbAuthBurst(content string, auth *regexp.Regexp) bool {
	var hits [dbAuthThreshold]int
	n, line := 0, 0
	for text := range strings.SplitSeq(content, "\n") {
		if auth.MatchString(text) {
			i := n % len(hits)
			if n >= len(hits)-1 && line-hits[(i+1)%len(hits)] < dbAuthWindow {
				return true
			}
			hits[i] = line
			n++
		}
		line++
	}
	return false
}

type dbOutput struct {
	buf bytes.Buffer
	hit bool
}

func (b *dbOutput) Write(p []byte) (int, error) {
	n := min(len(p), dbCLILimit-b.buf.Len())
	_, _ = b.buf.Write(p[:n])
	b.hit = b.hit || n < len(p)
	return len(p), nil
}

func (d *dbCheck) cli(source string, names, args, dropEnv []string) (string, bool) {
	return d.cliWithFallback(source, names, args, dropEnv, "", nil)
}

func (d *dbCheck) cliWithFallback(source string, names, args, dropEnv []string, optionalFlag string, fallback []string) (string, bool) {
	return d.cliInput(source, names, args, dropEnv, "", optionalFlag, fallback)
}

func (d *dbCheck) cliInput(source string, names, args, dropEnv []string, input, optionalFlag string, fallback []string) (string, bool) {
	var path string
	for _, name := range names {
		if resolved, err := exec.LookPath(name); err == nil {
			path = resolved
			break
		} else if !errors.Is(err, exec.ErrNotFound) && !errors.Is(err, os.ErrNotExist) {
			d.src.NoPermission(source, "不能安全执行数据库客户端")
			return "", false
		}
	}
	if path == "" {
		d.src.MissingDep(source, "未安装数据库客户端："+strings.Join(names, " / "))
		return "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = time.Second
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	for _, env := range os.Environ() {
		key, _, _ := strings.Cut(env, "=")
		keep := true
		for _, prefix := range dropEnv {
			if strings.HasPrefix(strings.ToUpper(key), prefix) {
				keep = false
				break
			}
		}
		if keep {
			cmd.Env = append(cmd.Env, env)
		}
	}
	if names[0] == "mysql" {
		cmd.Env = append(cmd.Env, "MYSQL_TEST_LOGIN_FILE="+os.DevNull)
	}
	cmd.Env = append(cmd.Env, "LC_ALL=C")
	var stdout, stderr dbOutput
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() != nil || errors.Is(err, exec.ErrWaitDelay) {
		d.src.HitLimit(source, 0, "数据库客户端达到运行时限")
		return "", false
	}
	output := stdout.buf.String()
	failure := strings.ToLower(stderr.buf.String())
	firstLine, _, _ := strings.Cut(strings.ToLower(output), "\n")
	switch {
	case stdout.hit || stderr.hit:
		d.src.HitLimit(source, stdout.buf.Len(), "数据库客户端达到输出字节上限")
		if names[0] == "journalctl" {
			return output, false
		}
		return "", false
	case optionalFlag != "" && strings.Contains(failure, "unrecognized option") && strings.Contains(failure, optionalFlag):
		return d.cliInput(source, names, fallback, dropEnv, input, "", nil)
	case names[0] == "journalctl":
		if err == nil && !strings.Contains(failure, "permission") && !strings.Contains(failure, "not seeing messages") {
			return output, true
		}
		d.src.NoPermission(source, "无法读取 MySQL/MariaDB 系统服务日志")
	case names[0] == "sqlcmd" && (sqlcmdCertError(failure) || sqlcmdCertError(firstLine)):
		d.src.NoPermission(source, "SQL Server TLS 证书验证失败；请配置客户端信任的服务器证书")
	case source == mysqlErrorLogSource && strings.HasPrefix(failure, "error 1146 (42s02)"):
		d.src.NotFound(source, "当前实例未提供 performance_schema.error_log")
	case names[0] == "sqlcmd" && (sqlcmdConnectionError(failure) ||
		err != nil && sqlcmdConnectionError(strings.ToLower(output))):
		if d.mssqlInstalled {
			d.src.Unavailable(source, "已检测到本地 SQL Server，但无法连接默认实例；服务可能未运行、本地连接协议未启用或仅有命名实例")
		} else {
			d.src.NotFound(source, "本地数据库服务未响应")
		}
	case strings.Contains(failure, "connection refused"),
		strings.Contains(failure, "actively refused"),
		strings.Contains(failure, "can't connect to local"),
		strings.Contains(failure, "can't connect to mysql server on '127.0.0.1"),
		strings.Contains(failure, "is the server running locally"),
		strings.Contains(failure, "server was not found or was not accessible"):
		if names[0] == "ksql" || names[0] == "disql" {
			d.src.Unavailable(source, "本地数据库默认实例未响应，未能读取运行时元数据")
		} else {
			d.src.NotFound(source, "本地数据库服务未响应")
		}
	case err != nil || strings.HasPrefix(failure, "error") || names[0] != "sqlplus" && dbClientError(firstLine):
		d.src.NoPermission(source, "客户端未能读取元数据（认证、权限或查询失败）")
	default:
		return output, true
	}
	return "", false
}

func (d *dbCheck) aggregateCounts(source string, fields []string, signals int) ([]int, bool) {
	counts := make([]int, len(fields))
	valid := len(fields) == signals+1
	for i, field := range fields {
		count, err := strconv.Atoi(field)
		counts[i] = count
		valid = valid && err == nil && count >= 0 && count <= counts[0] && count <= dbAuthWindow
	}
	if !valid {
		d.src.NoPermission(source, "数据库客户端返回了无法识别的日志统计")
		return nil, false
	}
	return counts, true
}

func sqlcmdCertError(message string) bool {
	return strings.Contains(message, "certificate verify failed") ||
		strings.Contains(message, "certificate chain was issued by an authority that is not trusted") ||
		strings.Contains(message, "certificate signed by unknown authority")
}

func sqlcmdConnectionError(message string) bool {
	return strings.Contains(message, "connection refused") ||
		strings.Contains(message, "actively refused") ||
		strings.Contains(message, "is not found or not accessible") ||
		strings.Contains(message, "server was not found or was not accessible") ||
		strings.Contains(message, "could not open a connection to sql server") ||
		strings.Contains(message, "login timeout expired")
}

func dbClientError(line string) bool {
	line = strings.TrimPrefix(line, "\"")
	return strings.HasPrefix(line, "noauth ") || strings.HasPrefix(line, "noperm ") ||
		strings.HasPrefix(line, "err ") || strings.HasPrefix(line, "(error)") || strings.HasPrefix(line, "error:") ||
		strings.HasPrefix(line, "error,")
}

func (d *dbCheck) countFinding(source, name, reason string, score int, output string) {
	count, err := strconv.Atoi(strings.TrimSpace(output))
	if err != nil || count < 0 {
		d.src.NoPermission(source, "数据库客户端返回了无法识别的查询结果")
		return
	}
	d.src.Read(source, count, "")
	if count > 0 {
		d.finding(source, name, fmt.Sprintf("%s（%d 条）", reason, count), score)
	}
}

func dbHexText(value string) (string, bool) {
	b, err := hex.DecodeString(value)
	return string(b), err == nil && utf8.Valid(b) && !bytes.ContainsRune(b, 0)
}

func dbUTF16HexText(value string) (string, bool) {
	b, err := hex.DecodeString(value)
	if err != nil || len(b) == 0 || len(b)%2 != 0 {
		return "", false
	}
	code := make([]uint16, len(b)/2)
	for i := range code {
		code[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(code)), true
}

func dbDisplay(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return '�'
		}
		return r
	}, value)
}

func (d *dbCheck) inventory(source, output string, maxRows int, parse func(string) bool) {
	count := 0
	for row := range strings.SplitSeq(output, "\n") {
		row = strings.TrimSuffix(row, "\r")
		if row == "" {
			continue
		}
		if count == maxRows {
			d.src.HitLimit(source, count, "达到数据库元数据条目上限")
			return
		}
		if !parse(row) {
			d.src.NoPermission(source, "数据库客户端返回了无法识别的查询结果")
			return
		}
		count++
	}
	d.src.Read(source, count, "")
}
