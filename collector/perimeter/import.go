package perimeter

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/csv"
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
	PartPerimeter = "边界设备日志"
	maxBytes      = 32 << 20
	maxFiles      = 128
	maxFindings   = 1000
	maxRecords    = 100000
)

type importer struct {
	scope   model.SourceScope
	now     time.Time
	cutoff  time.Time
	seen    int
	records []record
}

func CollectPerimeter(path string, days int) []model.EventLogItem {
	if path == "" || shared.ScanAborted() {
		return nil
	}
	i := importer{scope: shared.SourceFor(model.DimLogAudit, PartPerimeter), now: time.Now()}
	if days = shared.EffectiveDays(days, 0); days > 0 {
		i.cutoff = i.now.AddDate(0, 0, -days)
	}
	info, err := os.Lstat(path)
	switch {
	case err != nil:
		i.fileError(path, err)
	case info.IsDir():
		i.walk(path)
	case info.Mode().IsRegular() && supported(path):
		i.read(path)
	default:
		i.scope.NotFound(path, "不是支持的边界日志文件或目录")
	}
	out, clipped := analyze(i.records)
	if clipped {
		i.scope.HitLimit(path, len(out), "边界日志事件输出达到上限")
	}
	return out
}

func supported(path string) bool {
	switch filepath.Ext(strings.ToLower(path)) {
	case ".log", ".txt", ".json", ".jsonl", ".csv", ".gz":
		return true
	}
	return false
}

func (i *importer) fileError(path string, err error) {
	if errors.Is(err, fs.ErrPermission) {
		i.scope.NoPermission(path, "无权限读取边界日志")
	} else {
		i.scope.NotFound(path, "无法读取或解压边界日志")
	}
}

func (i *importer) walk(root string) {
	files, inaccessible := 0, false
	filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if shared.ScanAborted() {
			return filepath.SkipAll
		}
		if err != nil {
			inaccessible = true
			i.fileError(path, err)
			return nil
		}
		if !d.Type().IsRegular() || !supported(path) {
			return nil
		}
		if files >= maxFiles || i.seen >= maxRecords {
			i.scope.HitLimit(root, files, "边界日志文件数或记录数达到上限")
			return filepath.SkipAll
		}
		files++
		i.read(path)
		return nil
	})
	if files == 0 && !inaccessible && !shared.ScanAborted() {
		i.scope.NotFound(root, "未找到支持的边界日志文件")
	}
}

func (i *importer) read(path string) {
	f, err := os.Open(path)
	if err != nil {
		i.fileError(path, err)
		return
	}
	defer f.Close()
	var reader io.Reader = f
	format := strings.ToLower(path)
	if strings.HasSuffix(format, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			i.fileError(path, err)
			return
		}
		defer gz.Close()
		reader = gz
		format = strings.TrimSuffix(format, ".gz")
	}
	buf, err := io.ReadAll(io.LimitReader(abortReader{reader}, maxBytes+1))
	switch {
	case shared.ScanAborted():
		i.scope.HitLimit(path, 0, "边界日志读取中断")
		return
	case err != nil:
		i.fileError(path, err)
		return
	case len(buf) > maxBytes:
		i.scope.HitLimit(path, 0, "边界日志解压后字节数达到上限")
		return
	}

	hint := filepath.Base(format)
	before := i.seen
	invalid, clipped := false, false
	add := func(f fields, raw string) {
		if i.seen >= maxRecords {
			clipped = true
			return
		}
		i.seen++
		rec, ok := normalize(f, raw, hint, i.now)
		if !ok {
			invalid = true
			return
		}
		if rec.at.IsZero() || !rec.at.Before(i.cutoff) {
			i.records = append(i.records, rec)
		}
	}
	body := bytes.TrimSpace(bytes.TrimPrefix(buf, []byte{0xef, 0xbb, 0xbf}))
	switch {
	case len(body) == 0:
	case body[0] == '{' || body[0] == '[' && json.Valid(body) || filepath.Ext(format) == ".json" || filepath.Ext(format) == ".jsonl":
		invalid = !readJSON(body, add, func() bool { return clipped || shared.ScanAborted() }) || invalid
	case filepath.Ext(format) == ".csv" || looksCSV(body):
		invalid = !readCSV(bytes.NewReader(body), add, func() bool { return clipped || shared.ScanAborted() }) || invalid
	default:
		s := bufio.NewScanner(bytes.NewReader(body))
		s.Buffer(make([]byte, 32<<10), maxBytes+1)
		for !clipped && !shared.ScanAborted() && s.Scan() {
			line := strings.TrimSpace(s.Text())
			if line != "" {
				f, raw := textFields(line)
				add(f, raw)
			}
		}
		invalid = invalid || s.Err() != nil
	}
	switch {
	case clipped:
		i.scope.HitLimit(path, i.seen-before, "边界日志记录数达到上限")
	case shared.ScanAborted():
		i.scope.HitLimit(path, i.seen-before, "边界日志读取中断")
	case invalid:
		i.scope.Record(path, model.SourceNotFound, i.seen-before, "文件包含无法识别或损坏的边界日志，结果可能不完整")
	default:
		i.scope.Read(path, i.seen-before, "已解析边界日志")
	}
}

type abortReader struct{ io.Reader }

func (r abortReader) Read(p []byte) (int, error) {
	if shared.ScanAborted() {
		return 0, io.ErrClosedPipe
	}
	return r.Reader.Read(p)
}

func readJSON(body []byte, add func(fields, string), done func() bool) bool {
	valid := true
	visit := func(obj map[string]any) {
		for _, k := range []string{"records", "events", "logs", "items", "data"} {
			if list, ok := obj[k].([]any); ok {
				for _, item := range list {
					if done() {
						break
					}
					if entry, ok := item.(map[string]any); ok {
						f := make(fields)
						flatten(f, "", entry, 0)
						add(f, "")
					} else {
						valid = false
					}
				}
				return
			}
		}
		f := make(fields)
		flatten(f, "", obj, 0)
		add(f, "")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	for !done() {
		if err := readJSONValue(dec, 0, visit, done); err != nil {
			if err == io.EOF {
				return valid
			}
			return false
		}
	}
	return valid
}

func readJSONValue(dec *json.Decoder, depth int, visit func(map[string]any), done func() bool) error {
	if depth > 8 {
		return errors.New("JSON nesting limit")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('['):
		for !done() && dec.More() {
			if err := readJSONValue(dec, depth+1, visit, done); err != nil {
				return io.ErrUnexpectedEOF
			}
		}
		if !done() {
			_, err = dec.Token()
		}
		return err
	case json.Delim('{'):
		obj := make(map[string]any)
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return io.ErrUnexpectedEOF
			}
			var value any
			if err := dec.Decode(&value); err != nil {
				return io.ErrUnexpectedEOF
			}
			obj[strings.ToLower(key.(string))] = value
		}
		if _, err := dec.Token(); err != nil {
			return io.ErrUnexpectedEOF
		}
		visit(obj)
		return nil
	default:
		return errors.New("unsupported JSON log")
	}
}

func looksCSV(body []byte) bool {
	line, _, _ := bytes.Cut(body, []byte{'\n'})
	row, err := csv.NewReader(bytes.NewReader(line)).Read()
	return err == nil && (csvHeader(row) || panOS(row) != nil)
}

func csvHeader(row []string) bool {
	n := 0
	for _, col := range row {
		switch fieldKey(col) {
		case "timestamp", "time", "datetime", "eventtime", "datecreated", "starttime", "start", "receivetime",
			"action", "status", "event", "type", "device", "vendor", "sourceip", "srcip", "src", "ip", "remoteaddr",
			"username", "user", "account", "command", "input", "destinationip", "dstip", "dst", "asset", "target":
			n++
		}
	}
	return n >= 2
}

func readCSV(rd io.Reader, add func(fields, string), done func() bool) bool {
	r := csv.NewReader(rd)
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true
	var header []string
	valid := true
	for !done() {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return false
		}
		if header == nil {
			if csvHeader(row) {
				header = row
				continue
			}
			if f := panOS(row); f != nil {
				add(f, "")
			} else {
				valid = false
			}
			continue
		}
		if len(row) != len(header) {
			valid = false
			continue
		}
		f := make(fields, len(row))
		for j, name := range header {
			f[fieldKey(name)] = row[j]
		}
		add(f, "")
	}
	return valid
}
