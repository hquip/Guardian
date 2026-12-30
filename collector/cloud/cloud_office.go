package cloud

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"guardian/collector/shared"
	"guardian/model"
)

const PartOfficeAudit = "云办公账号审计"

func CollectOfficeAudit(path string, days int) []model.EventLogItem {
	if path == "" || shared.ScanAborted() {
		return nil
	}
	scope := shared.SourceFor(model.DimLogAudit, PartOfficeAudit)
	info, err := os.Stat(path)
	if err != nil {
		recordCloudFileError(scope, path, err, "无法访问离线云办公审计路径")
		return nil
	}
	var a officeAudit
	if days = shared.EffectiveDays(days, 0); days > 0 {
		a.cutoff = time.Now().AddDate(0, 0, -days)
	}
	if !info.IsDir() {
		if !info.Mode().IsRegular() || !isOfficeAuditFile(path) {
			scope.NotFound(path, "需要普通 .json、.jsonl、.json.gz 或 .csv 文件")
			return nil
		}
		a.readFile(scope, path)
	} else {
		files, readable := 0, 0
		walkErr := fs.WalkDir(os.DirFS(path), ".", func(rel string, d fs.DirEntry, err error) error {
			name := path
			if rel != "." {
				name = filepath.Join(path, filepath.FromSlash(rel))
			}
			if shared.ScanAborted() {
				return filepath.SkipAll
			}
			if err != nil {
				recordCloudFileError(scope, name, err, "无法遍历云办公审计目录")
				if rel == "." {
					return err
				}
				return nil
			}
			if !d.Type().IsRegular() || !isOfficeAuditFile(name) {
				return nil
			}
			if files >= cloudAuditMaxFiles || a.clipped {
				a.clipped = true
				return filepath.SkipAll
			}
			files++
			if a.readFile(scope, name) {
				readable++
			}
			return nil
		})
		switch {
		case shared.ScanAborted(), walkErr != nil, a.clipped:
		case files == 0:
			scope.NotFound(path, "未找到支持的云办公审计文件")
		case readable == files:
			scope.Read(path, files, "已枚举离线云办公审计文件")
		default:
			scope.Record(path, model.SourceNotFound, readable, "部分或全部云办公审计文件无法完整解析")
		}
	}
	fileReportedLimit := !info.IsDir() && a.clipped
	if !shared.ScanAborted() {
		a.correlate()
	}
	if a.clipped && !fileReportedLimit {
		scope.HitLimit(path, a.records, "云办公审计文件数、记录数或命中数达到上限")
	}
	return a.findings
}

func isOfficeAuditFile(path string) bool {
	return isCloudAuditFile(path) || strings.EqualFold(filepath.Ext(path), ".csv")
}

type officeAudit struct {
	cutoff   time.Time
	findings []model.EventLogItem
	activity []officeEvent
	seen     map[officeEventID]map[string]int
	records  int
	clipped  bool
}

type officeExportContext struct {
	provider, tenant string
}

type officeEventID struct {
	provider, id string
}

func (a *officeAudit) add(item model.EventLogItem) {
	if len(a.findings) >= cloudAuditMaxFindings {
		a.clipped = true
		return
	}
	a.findings = append(a.findings, item)
}

func (a *officeAudit) addForRecord(key officeEventID, item model.EventLogItem) {
	indices := a.seen[key]
	if index, exists := indices[item.Category]; exists {
		if a.findings[index].RiskScore < item.RiskScore {
			a.findings[index] = item
		}
		return
	}
	index := len(a.findings)
	a.add(item)
	if index < len(a.findings) {
		if indices == nil {
			indices = make(map[string]int)
			a.seen[key] = indices
		}
		indices[item.Category] = index
	}
}

func (a *officeAudit) readFile(scope model.SourceScope, path string) bool {
	f, err := os.Open(path)
	if err != nil {
		recordCloudFileError(scope, path, err, "无法打开云办公审计文件")
		return false
	}
	defer f.Close()
	var input io.Reader = f
	name := strings.ToLower(path)
	if strings.HasSuffix(name, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			scope.NotFound(path, "无法解压云办公审计文件")
			return false
		}
		defer gz.Close()
		input = gz
	}
	limited := &io.LimitedReader{R: input, N: cloudAuditMaxBytes + 1}
	rd := bufio.NewReader(limited)
	if bom, _ := rd.Peek(3); bytes.Equal(bom, []byte{0xef, 0xbb, 0xbf}) {
		_, _ = rd.Discard(3)
	}
	before := a.records
	var valid bool
	switch {
	case strings.HasSuffix(name, ".csv"):
		valid = a.readCSV(rd)
	case strings.HasSuffix(name, ".jsonl"):
		valid = a.readJSONLines(rd)
	default:
		valid = a.readJSON(rd)
	}
	count := a.records - before
	switch {
	case shared.ScanAborted():
		return false
	case limited.N == 0 || a.clipped:
		scope.HitLimit(path, count, "云办公审计字节数、记录数或命中数达到上限")
	case !valid:
		scope.Record(path, model.SourceNotFound, count, "文件包含无效或无法识别的云办公审计记录，结果可能不完整")
	default:
		scope.Read(path, count, "已解析离线云办公审计记录")
		return true
	}
	return false
}

func (a *officeAudit) readJSON(rd io.Reader) bool {
	dec := json.NewDecoder(rd)
	var raw json.RawMessage
	seen, valid := false, true
	for !a.clipped && !shared.ScanAborted() {
		switch dec.Decode(&raw) {
		case io.EOF:
			return seen && valid
		case nil:
			seen = true
			valid = utf8.Valid(raw) && a.readValue(raw, officeExportContext{}, 0) && valid
		default:
			return false
		}
	}
	return false
}

func (a *officeAudit) readJSONLines(rd io.Reader) bool {
	s := bufio.NewScanner(rd)
	s.Buffer(make([]byte, 32<<10), cloudAuditMaxBytes+1)
	seen, valid := false, true
	for !a.clipped && !shared.ScanAborted() && s.Scan() {
		if row := bytes.TrimSpace(s.Bytes()); len(row) > 0 {
			seen = true
			valid = utf8.Valid(row) && a.readValue(row, officeExportContext{}, 0) && valid
		}
	}
	return seen && valid && s.Err() == nil
}

func (a *officeAudit) readValue(raw json.RawMessage, ctx officeExportContext, depth int) bool {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || depth > 8 {
		return false
	}
	switch raw[0] {
	case '[':
		dec := json.NewDecoder(bytes.NewReader(raw))
		_, _ = dec.Token()
		valid := true
		var row json.RawMessage
		for !a.clipped && !shared.ScanAborted() && dec.More() {
			if dec.Decode(&row) != nil {
				return false
			}
			valid = a.readValue(row, ctx, depth+1) && valid
		}
		_, err := dec.Token()
		return valid && err == nil && dec.Decode(&row) == io.EOF
	case '{':
		var o cloudAuditObject
		if json.Unmarshal(raw, &o) != nil {
			return false
		}
		if explicit := officeProvider(o.text("provider", "platform", "vendor")); explicit != "" {
			ctx.provider = explicit
		}
		if o.field("auditData") != nil || officeEventName(o) != "" || officeGraphSignIn(o) || officeWeComNumeric(o) {
			return a.readRecord(o, ctx)
		}
		if tenant := officeTargetTenant(o); tenant != "" {
			ctx.tenant = tenant
		}
		for _, wrapper := range []struct{ key, provider string }{
			{"value", officeM365}, {"data", officeFeishu}, {"items", officeFeishu}, {"events", officeFeishu},
			{"result", officeDingTalk}, {"logList", officeDingTalk}, {"recordList", officeWeCom}, {"records", ""}, {"list", ""},
		} {
			nested := bytes.TrimSpace(o.field(wrapper.key))
			if len(nested) == 0 || nested[0] != '[' && (nested[0] != '{' || wrapper.key != "data" && wrapper.key != "result") {
				continue
			}
			if ctx.provider == "" {
				ctx.provider = wrapper.provider
			}
			return a.readValue(nested, ctx, depth+1)
		}
	}
	return false
}

func officeColumn(header string) string {
	switch officeKey(header) {
	case "dateutc", "datetimeutc", "dateandtimeutc":
		return "createdDateTime"
	case "username":
		return "userName"
	case "userprincipalname":
		return "userPrincipalName"
	case "clientapp":
		return "clientAppUsed"
	case "signinerrorcode", "statuserrorcode", "errorcode":
		return "errorCode"
	case "conditionalaccess", "conditionalaccessstatus":
		return "conditionalAccessStatus"
	case "risklevelduringsignin":
		return "riskLevelDuringSignIn"
	case "risklevelaggregated":
		return "riskLevelAggregated"
	case "riskstate":
		return "riskState"
	case "ipaddress":
		return "ipAddress"
	case "resourcetenantid":
		return "resourceTenantId"
	case "hometenantid":
		return "homeTenantId"
	case "recordid":
		return "recordId"
	case "requestid":
		return "requestId"
	case "eventid":
		return "eventId"
	case "auditid":
		return "auditId"
	case "uniqueid":
		return "uniqueId"
	default:
		return strings.TrimSpace(header)
	}
}

func (a *officeAudit) readCSV(rd io.Reader) bool {
	reader := csv.NewReader(rd)
	headers, err := reader.Read()
	if err != nil {
		return false
	}
	schema := make(cloudAuditObject, len(headers))
	for i, key := range headers {
		headers[i] = officeColumn(key)
		if !utf8.ValidString(headers[i]) {
			return false
		}
		schema[headers[i]] = json.RawMessage(`"header"`)
	}
	if officeEventName(schema) == "" && schema.field("auditData") == nil && !officeGraphSignIn(schema) && !officeWeComNumeric(schema) {
		return false
	}
	var ctx officeExportContext
	if schema.field("auditData") != nil {
		ctx.provider = officeM365
	}
	valid := true
	for !a.clipped && !shared.ScanAborted() {
		row, err := reader.Read()
		switch err {
		case io.EOF:
			return valid
		case nil:
		default:
			if _, ok := err.(*csv.ParseError); !ok {
				return false
			}
			valid = false
			continue
		}
		o := make(cloudAuditObject, len(row))
		for i, value := range row {
			if !utf8.ValidString(value) {
				valid = false
				o = nil
				break
			}
			if value != "" && headers[i] != "" {
				o[headers[i]], _ = json.Marshal(value)
			}
		}
		if o != nil {
			valid = a.readRecord(o, ctx) && valid
		}
	}
	return false
}

func (a *officeAudit) readRecord(o cloudAuditObject, ctx officeExportContext) bool {
	if raw := o.field("auditData"); len(raw) != 0 {
		var payload string
		if json.Unmarshal(raw, &payload) == nil {
			raw = []byte(payload)
		}
		var data cloudAuditObject
		if json.Unmarshal(raw, &data) != nil || len(data) == 0 {
			return false
		}
		merged := make(cloudAuditObject, len(o)+len(data))
		inner := make(map[string]bool, len(data))
		for k, v := range data {
			merged[k], inner[officeKey(k)] = v, true
		}
		for k, v := range o {
			if !inner[officeKey(k)] {
				merged[k] = v
			}
		}
		ctx.provider, o = officeM365, merged
	}
	e, ok := parseOfficeEvent(o, ctx)
	if !ok {
		return false
	}
	if a.records >= cloudAuditMaxRecords {
		a.clipped = true
		return false
	}
	a.records++
	if !a.cutoff.IsZero() && !e.at.IsZero() && e.at.Before(a.cutoff) {
		return true
	}
	emit := a.add
	seen := false
	if id := officeRecordID(o, e.provider); id != "" {
		if a.seen == nil {
			a.seen = make(map[officeEventID]map[string]int)
		}
		key := officeEventID{e.provider, id}
		if _, seen = a.seen[key]; !seen {
			a.seen[key] = nil
		}
		emit = func(item model.EventLogItem) { a.addForRecord(key, item) }
	}
	applyOfficeRules(o, e, emit)
	if !seen && (e.signIn && e.outcome != officeUnknown || e.download) {
		e.action = ""
		a.activity = append(a.activity, e)
	}
	return true
}

func officeRecordID(o cloudAuditObject, provider string) string {
	if provider == officeFeishu {
		if id := officeIdentifier(o.text("uniqueId")); id != "" {
			return id
		}
		if o.field("eventModule", "operatorValue") != nil {
			// Feishu behavior audit event_id is not unique.
			return officeIdentifier(o.text("id", "recordId", "auditId"))
		}
	}
	return officeIdentifier(o.text("id", "eventId", "auditId", "recordId", "requestId"))
}
