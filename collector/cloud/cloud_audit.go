package cloud

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	PartAudit             = "云控制面审计"
	cloudAuditMaxBytes    = 32 << 20
	cloudAuditMaxFiles    = 128
	cloudAuditMaxFindings = 1000
	cloudAuditMaxRecords  = 100000
)

var errCloudAuditFormat = errors.New("unrecognized cloud audit JSON")

func CollectAudit(path string, days int) []model.EventLogItem {
	if path == "" {
		return nil
	}
	scope := shared.SourceFor(model.DimLogAudit, PartAudit)
	fi, err := os.Stat(path)
	if err != nil {
		recordCloudFileError(scope, path, err, "无法访问离线云审计路径")
		return nil
	}
	var cutoff time.Time
	if days = shared.EffectiveDays(days, 0); days > 0 {
		cutoff = time.Now().AddDate(0, 0, -days)
	}
	if !fi.IsDir() {
		if !fi.Mode().IsRegular() || !isCloudAuditFile(path) {
			scope.NotFound(path, "需要普通 .json、.jsonl 或 .json.gz 文件")
			return nil
		}
		return readCloudAuditFile(scope, path, cutoff, cloudAuditMaxFindings)
	}

	var out []model.EventLogItem
	var files int
	var clipped bool
	walkErr := fs.WalkDir(os.DirFS(path), ".", func(rel string, d fs.DirEntry, err error) error {
		name := path
		if rel != "." {
			name = filepath.Join(path, filepath.FromSlash(rel))
		}
		if err != nil {
			recordCloudFileError(scope, name, err, "无法遍历云审计目录")
			if rel == "." {
				return err
			}
			return nil
		}
		if shared.ScanAborted() {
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
	case shared.ScanAborted(), walkErr != nil:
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

func readCloudAuditFile(scope model.SourceScope, path string, cutoff time.Time, maxFindings int) []model.EventLogItem {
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
	limited := &io.LimitedReader{R: reader, N: cloudAuditMaxBytes}
	result := cloudAuditResult{cutoff: cutoff, maxFindings: maxFindings, sourceBase: filepath.Base(path)}
	buffer := bufio.NewReader(limited)
	if bom, _ := buffer.Peek(3); bytes.Equal(bom, []byte{0xef, 0xbb, 0xbf}) {
		buffer.Discard(3)
	}
	result.read(buffer, strings.HasSuffix(strings.ToLower(path), ".jsonl"))
	var overByteLimit bool
	if limited.N == 0 {
		var extra [1]byte
		n, err := io.ReadFull(reader, extra[:])
		overByteLimit = n != 0
		result.invalid = result.invalid || err != nil && err != io.EOF
	}
	switch {
	case overByteLimit || result.clipped:
		scope.HitLimit(path, len(result.items), "云审计字节数、记录数或命中数达到上限")
	case result.invalid:
		scope.Record(path, model.SourceNotFound, len(result.items), "文件包含无效或无法识别的云审计 JSON，结果可能不完整")
	default:
		scope.Read(path, len(result.items), "已解析离线云审计记录或配置快照")
	}
	return result.items
}

type cloudAuditResult struct {
	items            []model.EventLogItem
	sourceBase       string
	cutoff           time.Time
	maxFindings      int
	records          int
	invalid, clipped bool
	objectReads      map[cloudObjectReadKey]*cloudObjectReads
}

type cloudObjectReadKey struct {
	provider, account, principal, ip, bucket string
	window                                   int64
}

type cloudObjectReads struct {
	names map[string]struct{}
}

func (r *cloudAuditResult) countObjectRead(record cloudAuditObject, provider string, at time.Time) {
	if at.IsZero() || r.clipped || record.text("errorCode", "errorMessage") != "" {
		return
	}
	params := record.object("requestParameters", "request", "requestParams", "requestParam")
	bucket, name := params.text("bucketName", "bucket"), params.text("key", "objectName", "objectKey")
	ip := record.text("sourceIPAddress", "sourceIp", "clientIp", "remoteIp")
	principal := record.principal()
	identity := record.object("userIdentity", "user", "identity")
	account := identity.text("accountId")
	if account == "" && provider == "AWS CloudTrail" {
		arn := strings.SplitN(identity.text("arn"), ":", 6)
		if len(arn) == 6 && arn[0] == "arn" {
			account = arn[4]
		}
	}
	if bucket == "" || name == "" || len(bucket) > 256 || len(name) > 2048 ||
		principal == "-" || !shared.IsPublicIP(ip) {
		return
	}
	if r.objectReads == nil {
		r.objectReads = make(map[cloudObjectReadKey]*cloudObjectReads)
	}
	key := cloudObjectReadKey{provider, account, principal, ip, bucket, at.Unix() / 300}
	group := r.objectReads[key]
	if group == nil {
		group = &cloudObjectReads{names: make(map[string]struct{})}
		r.objectReads[key] = group
	}
	if len(group.names) >= 100 {
		return
	}
	group.names[name] = struct{}{}
	if len(group.names) == 100 {
		item := record.finding(cloudAuditRule{event: shared.CloudBulkReadCategory, reason: "同一主体和外部来源在五分钟窗口内读取至少 100 个对象", technique: "T1530", score: 55}, provider, at)
		r.addFinding(item)
	}
}

func (r *cloudAuditResult) read(rd io.Reader, jsonl bool) {
	if jsonl {
		s := bufio.NewScanner(rd)
		s.Buffer(make([]byte, 32<<10), cloudAuditMaxBytes+1)
		for !r.clipped && !shared.ScanAborted() && s.Scan() {
			line := bytes.TrimSpace(s.Bytes())
			if len(line) != 0 {
				dec := json.NewDecoder(bytes.NewReader(line))
				if !json.Valid(line) || r.readValue(dec, "", 0, false) != nil {
					r.invalid = true
				}
			}
		}
		if s.Err() != nil {
			r.invalid = true
		}
		return
	}

	dec := json.NewDecoder(rd)
	for !r.clipped && !shared.ScanAborted() {
		switch err := r.readValue(dec, "", 0, false); err {
		case nil:
		case io.EOF:
			return
		case errCloudAuditFormat:
			r.invalid = true
		default:
			r.invalid = true
			return
		}
	}
}

func (r *cloudAuditResult) readValue(dec *json.Decoder, provider string, depth int, embedded bool) (err error) {
	if depth > 8 {
		var skipped json.RawMessage
		if err := dec.Decode(&skipped); err != nil {
			return err
		}
		return errCloudAuditFormat
	}
	tok, err := dec.Token()
	if err != nil {
		if err == io.EOF && depth > 0 {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	defer func() {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
	}()
	switch tok {
	case json.Delim('['):
		for dec.More() && !r.clipped && !shared.ScanAborted() {
			if err := r.readValue(dec, provider, depth+1, false); err == errCloudAuditFormat {
				r.invalid = true
			} else if err != nil {
				return err
			}
		}
		if r.clipped || shared.ScanAborted() {
			return nil
		}
		_, err := dec.Token()
		return err
	case json.Delim('{'):
		return r.readObject(dec, provider, depth)
	default:
		if s, ok := tok.(string); ok && embedded {
			nested := json.NewDecoder(strings.NewReader(s))
			if err := r.readValue(nested, provider, depth, false); err != nil {
				return errCloudAuditFormat
			}
			if !r.clipped && !shared.ScanAborted() {
				if _, err := nested.Token(); err != io.EOF {
					return errCloudAuditFormat
				}
			}
			return nil
		}
		return errCloudAuditFormat
	}
}

func (r *cloudAuditResult) readObject(dec *json.Decoder, provider string, depth int) error {
	record := make(cloudAuditObject)
	var validWrapper, populatedWrapper bool
	for !r.clipped && !shared.ScanAborted() && dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key := tok.(string)
		nestedProvider := provider
		switch strings.ToLower(strings.ReplaceAll(key, "_", "")) {
		case "records", "cloudtrailevent":
			nestedProvider = "AWS CloudTrail"
		case "entries":
			nestedProvider = cloudAuditGCP
		case "value":
			nestedProvider = cloudAuditAzure
		case "eventset":
			nestedProvider = "Tencent CloudAudit"
		case "traces":
			nestedProvider = "Huawei CTS"
		case "events", "response", "event":
		default:
			var field json.RawMessage
			if err := dec.Decode(&field); err != nil {
				return err
			}
			record[key] = field
			continue
		}
		if !populatedWrapper {
			recordsBefore := r.records
			if err := r.readValue(dec, nestedProvider, depth+1, true); err == nil {
				validWrapper = true
				populatedWrapper = r.records > recordsBefore
			} else if err != errCloudAuditFormat {
				return err
			}
		} else {
			var skipped json.RawMessage
			if err := dec.Decode(&skipped); err != nil {
				return err
			}
		}
	}
	if r.clipped || shared.ScanAborted() {
		return nil
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	if validWrapper {
		return nil
	}
	return r.parseRecord(record, provider)
}

func (r *cloudAuditResult) parseRecord(record cloudAuditObject, provider string) error {
	name := record.text("eventName", "traceName", "action")
	var rule cloudAuditRule
	var ok bool
	switch {
	case record.field("protoPayload") != nil:
		provider = cloudAuditGCP
		payload := record.object("protoPayload")
		name = payload.text("methodName")
		rule, ok = cloudAuditGCPRule(name, payload)
	case record.field("operationName") != nil:
		provider = cloudAuditAzure
		name = record.object("operationName").text("value")
		if name == "" {
			name = record.text("operationName")
		}
		rule, ok = cloudAuditAzureRules[strings.ToLower(name)]
	default:
		if provider == cloudAuditGCP || provider == cloudAuditAzure {
			name = ""
		}
		rule, ok = cloudAuditRules[strings.ToLower(name)]
	}
	if name == "" {
		if r.readPosture(record) {
			return nil
		}
		return errCloudAuditFormat
	}
	if !r.countRecord() {
		return nil
	}
	timestamp := cloudAuditTime(record.text("eventTimestamp", "eventTime", "traceTime", "recordTime", "time", "timestamp"))
	if !r.cutoff.IsZero() && !timestamp.IsZero() && timestamp.Before(r.cutoff) {
		return nil
	}
	if strings.EqualFold(name, "GetObject") {
		r.countObjectRead(record, provider, timestamp)
	} else if ok {
		r.addFinding(record.finding(rule, provider, timestamp))
	}
	return nil
}

func (r *cloudAuditResult) countRecord() bool {
	if r.clipped || shared.ScanAborted() {
		return false
	}
	if r.records >= cloudAuditMaxRecords {
		r.clipped = true
		return false
	}
	r.records++
	return true
}

func (r *cloudAuditResult) addFinding(item model.EventLogItem) {
	if len(r.items) >= r.maxFindings {
		r.clipped = true
		return
	}
	r.items = append(r.items, item)
}
