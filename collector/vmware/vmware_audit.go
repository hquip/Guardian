package vmware

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	PartAudit    = "ESXi/vCenter 离线审计"
	maxFiles     = 128
	maxFileBytes = 32 << 20
	maxBytes     = 128 << 20
	maxEntries   = 100000
	maxFindings  = 1000
)

var rotatedLog = regexp.MustCompile(`(?i)(?:\.log[.-][0-9]+|-[0-9]+\.log)$`)

type evidence struct {
	path string
	line int
	when time.Time
}

type finding struct {
	evidence
	rule  string
	score int
}

func (f finding) location() string {
	if f.line > 0 {
		return f.path + ":" + strconv.Itoa(f.line)
	}
	return f.path
}

func (f finding) event(channel string) model.EventLogItem {
	item := model.EventLogItem{
		Channel: channel, Category: f.rule, Detail: f.location(), RiskScore: f.score,
		RiskLevel: shared.LevelFromScore(f.score), RiskReasons: []string{f.rule},
	}
	if !f.when.IsZero() {
		item.Time = f.when.Format(time.RFC3339Nano)
	}
	return item
}

type audit struct {
	scope     model.SourceScope
	now       time.Time
	cutoff    time.Time
	bytes     int64
	items     []finding
	failures  map[sshIdentity]int
	powerOffs map[shutdownSource]*shutdowns
	clipped   bool
}

func newAudit(scope model.SourceScope) *audit {
	return &audit{scope: scope, now: time.Now().UTC(), failures: make(map[sshIdentity]int), powerOffs: make(map[shutdownSource]*shutdowns)}
}

func (a *audit) add(e evidence, rule string, score int) {
	if len(a.items) == maxFindings {
		a.clipped = true
		return
	}
	a.items = append(a.items, finding{evidence: e, rule: rule, score: score})
}

func CollectAudit(path string, days int) []model.EventLogItem {
	if path == "" || shared.ScanAborted() {
		return nil
	}
	a := newAudit(shared.SourceFor(model.DimLogAudit, PartAudit))
	if days = shared.EffectiveDays(days, 0); days > 0 {
		a.cutoff = a.now.AddDate(0, 0, -days)
	}
	info, err := os.Stat(path)
	if err != nil {
		recordFileError(a.scope, path, err, "无法访问离线 VMware 审计路径")
		return nil
	}
	if info.IsDir() {
		a.walk(path)
	} else if info.Mode().IsRegular() && supported(path) {
		a.read(path)
	} else {
		a.scope.Unavailable(path, "需要支持的 VMware 文件或目录")
	}
	var out []model.EventLogItem
	for _, f := range a.items {
		out = append(out, f.event(PartAudit))
	}
	return out
}

func (a *audit) walk(root string) {
	files, entries := 0, 0
	incomplete := false
	_ = fs.WalkDir(os.DirFS(root), ".", func(rel string, d fs.DirEntry, err error) error {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if shared.ScanAborted() {
			return fs.SkipAll
		}
		if err != nil {
			incomplete = true
			recordFileError(a.scope, path, err, "无法遍历 VMware 审计目录")
			return nil
		}
		entries++
		if entries > maxEntries {
			a.clipped = true
			return fs.SkipAll
		}
		if d.IsDir() || !supported(path) {
			return nil
		}
		if files == maxFiles || a.bytes >= maxBytes || a.clipped {
			a.clipped = true
			return fs.SkipAll
		}
		files++
		if !d.Type().IsRegular() {
			a.scope.Unavailable(path, "未读取非常规文件或符号链接")
			return nil
		}
		a.read(path)
		return nil
	})
	switch {
	case a.clipped:
		a.scope.HitLimit(root, files, "VMware 审计目录条目、文件、字节或命中数达到上限")
	case shared.ScanAborted():
		a.scope.Unavailable(root, "VMware 审计已中止")
	case incomplete:
		if entries != 0 {
			a.scope.Record(root, model.SourceUnavailable, files, "VMware 审计目录枚举不完整")
		}
	case files == 0:
		a.scope.NotFound(root, "未找到支持的 VMware 审计文件")
	default:
		a.scope.Read(root, files, "已枚举 VMware 审计文件")
	}
}

func supported(path string) bool {
	name := strings.ToLower(filepath.Base(path))
	switch name {
	case "authorized_keys", "root", "boot.cfg", "local.sh":
		return true
	}
	switch filepath.Ext(name) {
	case ".log", ".txt", ".conf", ".sh", ".vmx", ".vmdk", ".json", ".jsonl", ".gz":
		return true
	}
	return rotatedLog.MatchString(name) || ransomwareName(name)
}

func recordFileError(scope model.SourceScope, path string, err error, detail string) {
	if !scope.RecordFileErr(path, err, detail) {
		scope.Unavailable(path, detail)
	}
}

func (a *audit) read(path string) {
	start := len(a.items)
	if ransomwareName(filepath.Base(path)) {
		a.add(evidence{path: path}, "数据存储勒索文件名或勒索信", 80)
		a.scope.Read(path, len(a.items)-start, "已检查文件名（未读取勒索文件内容）")
		return
	}
	if a.bytes >= maxBytes || a.clipped {
		a.scope.HitLimit(path, 0, "VMware 审计字节或命中数达到上限")
		return
	}
	file, err := os.Open(path)
	if err != nil {
		recordFileError(a.scope, path, err, "无法打开 VMware 文件")
		return
	}
	defer file.Close()
	var rd io.Reader = file
	name := strings.ToLower(filepath.Base(path))
	if strings.HasSuffix(name, ".gz") {
		gz, err := gzip.NewReader(file)
		if err != nil {
			a.scope.Unavailable(path, "无法解压 VMware 文件")
			return
		}
		defer gz.Close()
		rd = gz
		name = strings.TrimSuffix(name, ".gz")
	}

	limit := min(int64(maxFileBytes), maxBytes-a.bytes)
	lr := &io.LimitedReader{R: rd, N: limit + 1}
	buffer := bufio.NewReader(lr)
	if bom, _ := buffer.Peek(3); string(bom) == "\ufeff" {
		_, _ = buffer.Discard(3)
	}
	var uninspectedDisk bool
	if strings.HasSuffix(name, ".vmdk") {
		header, _ := buffer.Peek(4)
		uninspectedDisk = string(header) == "KDMV" || string(header) == "COWD" ||
			strings.HasSuffix(name, "-flat.vmdk") || strings.HasSuffix(name, "-delta.vmdk") ||
			strings.HasSuffix(name, "-sesparse.vmdk")
	}
	if !uninspectedDisk {
		if strings.HasSuffix(name, ".json") {
			err = a.readJSON(evidence{path: path}, name, buffer)
		} else {
			err = a.readLines(path, name, buffer)
		}
	}
	a.bytes += limit + 1 - lr.N
	count := len(a.items) - start
	switch {
	case shared.ScanAborted():
		a.scope.Record(path, model.SourceUnavailable, count, "VMware 文件读取已中止")
	case uninspectedDisk:
		a.scope.Unavailable(path, "仅检查文本 VMDK 描述符，未读取二进制磁盘数据")
	case lr.N == 0 || a.clipped:
		a.scope.HitLimit(path, count, "VMware 文件字节或命中数达到上限")
	case err != nil:
		a.scope.Record(path, model.SourceUnavailable, count, "VMware 文件或记录读取失败")
	default:
		a.scope.Read(path, count, "已检查 VMware 文件")
	}
}

func (a *audit) readLines(path, name string, rd io.Reader) error {
	scanner := bufio.NewScanner(rd)
	scanner.Buffer(make([]byte, 32<<10), maxFileBytes+1)
	var invalid bool
	for line := 1; !a.clipped && !shared.ScanAborted() && scanner.Scan(); line++ {
		e := evidence{path: path, line: line}
		if strings.HasSuffix(name, ".jsonl") {
			if strings.TrimSpace(scanner.Text()) == "" {
				continue
			}
			if a.readJSON(e, name, strings.NewReader(scanner.Text())) != nil {
				invalid = true
			}
		} else {
			a.inspect(e, name, scanner.Text())
		}
	}
	if invalid {
		return errors.New("invalid VMware JSONL")
	}
	return scanner.Err()
}

func (a *audit) readJSON(e evidence, name string, rd io.Reader) error {
	dec := json.NewDecoder(rd)
	for !a.clipped && !shared.ScanAborted() {
		var record any
		switch err := dec.Decode(&record); err {
		case io.EOF:
			return nil
		case nil:
			if !a.inspectJSON(e, name, record) {
				return errors.New("invalid VMware JSON record")
			}
		default:
			return err
		}
	}
	return nil
}

func (a *audit) inspectJSON(e evidence, name string, value any) bool {
	if a.clipped || shared.ScanAborted() {
		return true
	}
	switch v := value.(type) {
	case []any:
		valid := true
		for _, record := range v {
			if !a.inspectJSON(e, name, record) {
				valid = false
			}
		}
		return valid
	case map[string]any:
		for _, key := range []string{"eventTime", "timestamp", "@timestamp", "time", "createdTime"} {
			if stamp, ok := v[key].(string); ok {
				if parsed, ok := shared.ParseFlexTime(stamp); ok {
					e.when = parsed
					break
				}
			}
		}
		for _, key := range []string{"events", "Events", "records", "Records", "items", "value", "result", "results", "entries", "data"} {
			if nested, ok := v[key].([]any); ok {
				return a.inspectJSON(e, name, nested)
			}
		}
		data, _ := json.Marshal(v)
		fields := []string{}
		for _, key := range []string{"method", "message", "msg", "fullFormattedMessage", "command", "event", "eventName", "action", "operation", "path", "uri", "requestPath"} {
			if value, ok := v[key].(string); ok {
				fields = append(fields, value)
			}
		}
		a.inspect(e, name, strings.Join(fields, " ")+" "+string(data))
		return true
	default:
		return false
	}
}
