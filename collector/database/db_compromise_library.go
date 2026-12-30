package database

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

	"guardian/collector/shared"
	"guardian/model"
)

const dbLibraryLimit = 16 << 20

var dbExecutionSymbols = []struct {
	name string
	re   *regexp.Regexp
}{
	{"system", regexp.MustCompile(`(^|\x00)system(\x00|$)`)},
	{"popen", regexp.MustCompile(`(^|\x00)popen(\x00|$)`)},
	{"execve", regexp.MustCompile(`(^|\x00)execve(\x00|$)`)},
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

func (d *dbCheck) inspectLibrary(path string, redis bool) dbLibraryEvidence {
	if !filepath.IsAbs(path) || NonlocalPath(path) {
		d.src.NoPermission(dbDisplay(path), "库路径不是可安全读取的本地绝对路径")
		return dbLibraryEvidence{}
	}
	path = filepath.Clean(path)
	if d.libraries == nil {
		d.libraries = make(map[string]dbLibraryEvidence)
	}
	if evidence, ok := d.libraries[path]; ok {
		return evidence
	}
	if len(d.libraries) == dbInventoryLimit {
		d.src.HitLimit(d.engine+" 本地库检查", len(d.libraries), "达到库文件数上限")
		return dbLibraryEvidence{}
	}
	if d.verify == nil {
		d.verify = shared.NewPackageVerifier()
	}
	status := d.verify(path, d.src)
	data, ok := ReadIntegrityLibrary(path, d.src)
	evidence := dbLibraryEvidence{status: status, suspicious: status.Suspicious()}
	if ok {
		format, detail := DescribeIntegrityLibrary(data)
		indicators := dbLibraryIndicators(data, redis)
		evidence.detail = detail + "；" + status.Detail()
		evidence.suspicious = evidence.suspicious || format == ""
		for _, indicator := range indicators {
			// Redis 模块注册命令是正常 API，不能单独作为风险依据。
			evidence.suspicious = evidence.suspicious || (status != shared.PkgVerified && indicator != "RedisModule_CreateCommand")
		}
		if len(indicators) > 0 {
			evidence.detail += "；命中：" + strings.Join(indicators, ", ")
		}
	} else if status.Suspicious() {
		evidence.detail = status.Detail()
	}
	d.libraries[path] = evidence
	return evidence
}

type dbLibraryEvidence struct {
	detail     string
	suspicious bool
	status     shared.PkgFileStatus
}

func ReadIntegrityLibrary(path string, src model.SourceScope) ([]byte, bool) {
	st, err := os.Stat(path)
	if err != nil {
		shared.RecordIntegrityError(src, path, err)
		return nil, false
	}
	if !st.Mode().IsRegular() {
		src.NoPermission(path, "不是可读取的常规库文件")
		return nil, false
	}
	if st.Size() > dbLibraryLimit {
		src.HitLimit(path, 0, "库文件超过完整哈希检查的字节上限")
		return nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		shared.RecordIntegrityError(src, path, err)
		return nil, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, dbLibraryLimit+1))
	if err != nil {
		shared.RecordIntegrityError(src, path, err)
		return nil, false
	}
	if len(data) > dbLibraryLimit {
		src.HitLimit(path, len(data), "库文件超过完整哈希检查的字节上限")
		return nil, false
	}
	src.Read(path, len(data), "")
	return data, true
}

func DescribeIntegrityLibrary(data []byte) (string, string) {
	format := dbLibraryFormat(data)
	formatLabel := format
	if formatLabel == "" {
		formatLabel = "无有效 ELF/PE 标识"
	}
	return format, fmt.Sprintf("SHA256=%x；格式：%s", sha256.Sum256(data), formatLabel)
}
