package collector

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const dbLibraryLimit = 16 << 20

var dbExecutionSymbols = []struct {
	name string
	re   *regexp.Regexp
}{
	{"system", regexp.MustCompile(`(^|[^A-Za-z0-9_])system([^A-Za-z0-9_]|$)`)},
	{"popen", regexp.MustCompile(`(^|[^A-Za-z0-9_])popen([^A-Za-z0-9_]|$)`)},
	{"execve", regexp.MustCompile(`(^|[^A-Za-z0-9_])execve([^A-Za-z0-9_]|$)`)},
}

func dbLibraryIndicators(data []byte, redis bool) []string {
	var matches []string
	for _, symbol := range dbExecutionSymbols {
		if bytes.Contains(data, []byte(symbol.name)) && symbol.re.Match(data) {
			matches = append(matches, symbol.name)
		}
	}
	indicators := []string{"/bin/sh", "cmd.exe"}
	if redis {
		indicators = append(indicators, "RedisModule_CreateCommand", "system.exec", "system.rev")
	}
	for _, indicator := range indicators {
		if bytes.Contains(data, []byte(indicator)) {
			matches = append(matches, indicator)
		}
	}
	return matches
}

func dbLibraryFormat(data []byte) string {
	if len(data) >= 16 && bytes.HasPrefix(data, []byte("\x7fELF")) {
		return "ELF"
	}
	if len(data) >= 64 && bytes.HasPrefix(data, []byte("MZ")) {
		offset := uint64(binary.LittleEndian.Uint32(data[60:64]))
		if offset >= 64 && offset+4 <= uint64(len(data)) && bytes.Equal(data[offset:offset+4], []byte("PE\x00\x00")) {
			return "PE"
		}
	}
	return ""
}

func dbSuspiciousLibraryPath(path string) bool {
	path = dbSlashPath(path)
	return strings.Contains(path, "/tmp/") || strings.Contains(path, "/dev/shm/") ||
		strings.Contains(path, "/temp/") || strings.Contains(path, "/var/tmp/")
}

func (d *dbCheck) inspectLibrary(path string, redis bool) (string, bool) {
	if !filepath.IsAbs(path) || dbNonlocalPath(path) {
		d.src.NoPermission(dbDisplay(path), "库路径不是可安全读取的本地绝对路径")
		return "", false
	}
	path = filepath.Clean(path)
	if d.libraries == nil {
		d.libraries = make(map[string]dbLibraryEvidence)
	}
	if evidence, ok := d.libraries[path]; ok {
		return evidence.detail, evidence.suspicious
	}
	if len(d.libraries) == dbInventoryLimit {
		d.src.HitLimit(d.engine+" 本地库检查", len(d.libraries), "达到库文件数上限")
		return "", false
	}
	evidence := d.readLibrary(path, redis)
	d.libraries[path] = evidence
	return evidence.detail, evidence.suspicious
}

type dbLibraryEvidence struct {
	detail     string
	suspicious bool
}

func (d *dbCheck) readLibrary(path string, redis bool) dbLibraryEvidence {
	st, err := os.Stat(path)
	if err != nil {
		d.fileError(path, err)
		return dbLibraryEvidence{}
	}
	if !st.Mode().IsRegular() {
		d.src.NoPermission(path, "不是可读取的常规库文件")
		return dbLibraryEvidence{}
	}
	if st.Size() > dbLibraryLimit {
		d.src.HitLimit(path, 0, "库文件超过完整哈希检查的字节上限")
		return dbLibraryEvidence{}
	}
	f, err := os.Open(path)
	if err != nil {
		d.fileError(path, err)
		return dbLibraryEvidence{}
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, dbLibraryLimit+1))
	if err != nil {
		d.fileError(path, err)
		return dbLibraryEvidence{}
	}
	if len(data) > dbLibraryLimit {
		d.src.HitLimit(path, len(data), "库文件超过完整哈希检查的字节上限")
		return dbLibraryEvidence{}
	}
	d.src.Read(path, len(data), "")
	format := dbLibraryFormat(data)
	indicators := dbLibraryIndicators(data, redis)
	suspicious := format == ""
	for _, indicator := range indicators {
		// Redis 模块注册命令是正常 API，不能单独作为风险依据。
		suspicious = suspicious || indicator != "RedisModule_CreateCommand"
	}
	if format == "" {
		format = "无有效 ELF/PE 标识"
	}
	detail := fmt.Sprintf("SHA256=%x；格式：%s", sha256.Sum256(data), format)
	if len(indicators) > 0 {
		detail += "；命中：" + strings.Join(indicators, ", ")
	}
	return dbLibraryEvidence{detail, suspicious}
}
