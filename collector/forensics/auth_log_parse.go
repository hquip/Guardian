package forensics

import (
	"sort"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// AnalyzeTextAuthLogs scores authentication records supplied by a read-only source.
func AnalyzeTextAuthLogs(files []string, cutoff time.Time, read func(string) ([]string, error)) []model.EventLogItem {
	out := collectTextAuth(files, cutoff, model.SourceScope{}, func(path string, visit func(string) bool) (int, error) {
		lines, err := read(path)
		for i, line := range lines {
			if !visit(line) {
				return i + 1, err
			}
		}
		return len(lines), err
	})
	SortLinuxEventLogs(out)
	return out
}

func SortLinuxEventLogs(events []model.EventLogItem) {
	sort.SliceStable(events, func(i, j int) bool {
		a, b := events[i], events[j]
		if a.RiskScore != b.RiskScore {
			return a.RiskScore > b.RiskScore
		}
		at, bt := shared.CorrelationTime(model.EventLogItem{Time: a.Time}), shared.CorrelationTime(model.EventLogItem{Time: b.Time})
		if at.IsZero() && bt.IsZero() {
			return a.Time > b.Time
		}
		return at.After(bt)
	})
}

// parseAuthTime 提取认证日志行的时间戳：返回展示字符串与解析后的时间。
// 兼容现代 ISO8601/RFC3339（如 2026-06-21T00:00:03.885786+08:00）与传统 syslog（如 Jun 29 13:40:05，
// 无年份按当前年推断、未来时间回退一年）。解析失败时时间为零值（调用方不据此过滤）。
func parseAuthTime(line string) (string, time.Time) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", time.Time{}
	}
	if len(line) >= 19 && line[4] == '-' && line[7] == '-' && (line[10] == 'T' || line[10] == ' ') {
		tok := line
		if sp := strings.IndexByte(line, ' '); sp > 0 {
			tok = line[:sp]
		}
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05-0700"} {
			if pt, err := time.Parse(layout, tok); err == nil {
				return pt.Format(time.RFC3339Nano), pt
			}
		}
		for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
			if pt, err := time.ParseInLocation(layout, line[:19], time.Local); err == nil {
				return shared.FmtTime(pt), pt
			}
		}
	}
	if len(line) >= 15 {
		disp := strings.TrimSpace(line[:15])
		if pt, err := time.Parse("Jan _2 15:04:05", disp); err == nil {
			now := time.Now()
			pt = time.Date(now.Year(), pt.Month(), pt.Day(), pt.Hour(), pt.Minute(), pt.Second(), 0, time.Local)
			if pt.After(now.Add(24 * time.Hour)) {
				pt = pt.AddDate(-1, 0, 0)
			}
			return shared.FmtTime(pt), pt
		}
		return disp, time.Time{}
	}
	return line, time.Time{}
}
