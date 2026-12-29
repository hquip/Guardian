package collector

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	partCloudAudit        = "云控制面审计"
	cloudAuditMaxBytes    = 32 << 20
	cloudAuditMaxFiles    = 128
	cloudAuditMaxFindings = 1000
	cloudAuditMaxRecords  = 100000
)

var errCloudAuditFormat = errors.New("unrecognized cloud audit JSON")

func CollectCloudAudit(path string, days int) []EventLogItem {
	if path == "" {
		return nil
	}
	scope := SourceFor(DimLogAudit, partCloudAudit)
	fi, err := os.Stat(path)
	if err != nil {
		recordCloudFileError(scope, path, err, "无法访问离线云审计路径")
		return nil
	}
	var cutoff time.Time
	if days = effectiveDays(days, 0); days > 0 {
		cutoff = time.Now().AddDate(0, 0, -days)
	}
	if !fi.IsDir() {
		if !fi.Mode().IsRegular() || !isCloudAuditFile(path) {
			scope.NotFound(path, "需要普通 .json、.jsonl 或 .json.gz 文件")
			return nil
		}
		return readCloudAuditFile(scope, path, cutoff, cloudAuditMaxFindings)
	}

	var out []EventLogItem
	var files int
	var clipped bool
	walkErr := filepath.WalkDir(path, func(name string, d os.DirEntry, err error) error {
		if err != nil {
			recordCloudFileError(scope, name, err, "无法遍历云审计目录")
			if name == path {
				return err
			}
			return nil
		}
		if ScanAborted() {
			return filepath.SkipAll
		}
		if !d.Type().IsRegular() || !isCloudAuditFile(name) {
			return nil
		}
		if files >= cloudAuditMaxFiles || len(out) >= cloudAuditMaxFindings {
			clipped = true
			return filepath.SkipAll
		}
		files++
		out = append(out, readCloudAuditFile(scope, name, cutoff, cloudAuditMaxFindings-len(out))...)
		return nil
	})
	switch {
	case clipped:
		scope.HitLimit(path, len(out), "离线云审计文件数或命中数达到上限")
	case ScanAborted(), walkErr != nil:
	case files == 0:
		scope.NotFound(path, "未找到支持的云审计文件")
	default:
		scope.Read(path, files, "已枚举离线云审计文件")
	}
	return out
}

func isCloudAuditFile(path string) bool {
	path = strings.ToLower(path)
	return strings.HasSuffix(path, ".json") || strings.HasSuffix(path, ".jsonl") || strings.HasSuffix(path, ".json.gz")
}

func readCloudAuditFile(scope SourceScope, path string, cutoff time.Time, maxFindings int) []EventLogItem {
	file, err := os.Open(path)
	if err != nil {
		recordCloudFileError(scope, path, err, "无法打开云审计文件")
		return nil
	}
	defer file.Close()
	var reader io.Reader = file
	if strings.HasSuffix(strings.ToLower(path), ".json.gz") {
		gz, err := gzip.NewReader(file)
		if err != nil {
			scope.NotFound(path, "无法解压云审计文件")
			return nil
		}
		defer gz.Close()
		reader = gz
	}
	limited := &io.LimitedReader{R: reader, N: cloudAuditMaxBytes + 1}
	result := cloudAuditResult{cutoff: cutoff, maxFindings: maxFindings}
	buffer := bufio.NewReader(limited)
	if bom, _ := buffer.Peek(3); bytes.Equal(bom, []byte{0xef, 0xbb, 0xbf}) {
		buffer.Discard(3)
	}
	result.read(buffer, strings.HasSuffix(strings.ToLower(path), ".jsonl"))
	switch {
	case limited.N == 0 || result.clipped:
		scope.HitLimit(path, len(result.items), "云审计字节数、记录数或命中数达到上限")
	case result.invalid:
		scope.Record(path, SourceNotFound, len(result.items), "文件包含无效或无法识别的云审计 JSON，结果可能不完整")
	default:
		scope.Read(path, len(result.items), "已解析离线云审计记录")
	}
	return result.items
}

type cloudAuditResult struct {
	items            []EventLogItem
	cutoff           time.Time
	maxFindings      int
	records          int
	invalid, clipped bool
}

func (r *cloudAuditResult) read(rd io.Reader, jsonl bool) {
	if jsonl {
		s := bufio.NewScanner(rd)
		s.Buffer(make([]byte, 32<<10), cloudAuditMaxBytes+2)
		for !r.clipped && !ScanAborted() && s.Scan() {
			line := bytes.TrimSpace(s.Bytes())
			if len(line) != 0 && r.parse(line, "", 0) != nil {
				r.invalid = true
			}
		}
		if s.Err() != nil {
			r.invalid = true
		}
		return
	}

	dec := json.NewDecoder(rd)
	for !r.clipped && !ScanAborted() {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			r.invalid = r.invalid || err != io.EOF
			return
		}
		if r.parse(raw, "", 0) != nil {
			r.invalid = true
		}
	}
}

func (r *cloudAuditResult) parse(raw json.RawMessage, provider string, depth int) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || depth > 8 {
		return errCloudAuditFormat
	}
	if raw[0] == '[' {
		dec := json.NewDecoder(bytes.NewReader(raw))
		if _, err := dec.Token(); err != nil {
			return err
		}
		for dec.More() && !r.clipped && !ScanAborted() {
			var record json.RawMessage
			if err := dec.Decode(&record); err != nil {
				return err
			}
			if r.parse(record, provider, depth+1) != nil {
				r.invalid = true
			}
		}
		if r.clipped || ScanAborted() {
			return nil
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
		var extra json.RawMessage
		if err := dec.Decode(&extra); err != io.EOF {
			return errCloudAuditFormat
		}
		return nil
	}
	var record cloudAuditObject
	if err := json.Unmarshal(raw, &record); err != nil {
		return err
	}
	for _, envelope := range []struct{ key, provider string }{
		{"Records", "AWS CloudTrail"}, {"Events", provider}, {"EventSet", "Tencent CloudAudit"}, {"traces", "Huawei CTS"},
		{"Response", provider}, {"CloudTrailEvent", "AWS CloudTrail"}, {"Event", provider},
	} {
		if nested := record.field(envelope.key); len(nested) > 0 {
			if nested[0] == '"' {
				var value string
				if err := json.Unmarshal(nested, &value); err != nil {
					return err
				}
				nested = json.RawMessage(value)
			}
			if err := r.parse(nested, envelope.provider, depth+1); err == nil {
				return nil
			} else if record.text("eventName", "traceName", "action") == "" {
				return err
			}
		}
	}
	name := record.text("eventName", "traceName", "action")
	if name == "" {
		return errCloudAuditFormat
	}
	if r.records >= cloudAuditMaxRecords {
		r.clipped = true
		return nil
	}
	r.records++
	rule, ok := cloudAuditRules[strings.ToLower(name)]
	if !ok {
		return nil
	}
	timestamp := cloudAuditTime(record.text("eventTime", "traceTime", "recordTime", "time", "timestamp"))
	if !r.cutoff.IsZero() && !timestamp.IsZero() && timestamp.Before(r.cutoff) {
		return nil
	}
	if len(r.items) >= r.maxFindings {
		r.clipped = true
		return nil
	}
	r.items = append(r.items, record.finding(rule, provider, timestamp))
	return nil
}
