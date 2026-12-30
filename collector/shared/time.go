package shared

import (
	"strings"
	"time"
)

// flexTimeLayouts 各来源（Web 日志 / 系统日志 / syslog / RFC3339…）可能出现的时间格式。
var flexTimeLayouts = []string{
	"2006-01-02 15:04:05", "2006/01/02 15:04:05",
	"02/Jan/2006:15:04:05 -0700", "02/Jan/2006:15:04:05",
	time.RFC3339, "2006-01-02T15:04:05",
	"2006-01-02 15:04", "Jan 2 15:04:05", "Jan  2 15:04:05",
}

// ParseFlexTime 尝试用多种常见格式解析时间字符串；syslog 等无年份格式补为当年。
func ParseFlexTime(s string) (time.Time, bool) {
	return ParseFlexTimeInLocation(s, time.UTC)
}

// ParseFlexTimeInLocation uses loc when the timestamp has no explicit zone.
func ParseFlexTimeInLocation(s string, loc *time.Location) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, l := range flexTimeLayouts {
		if t, err := time.ParseInLocation(l, s, loc); err == nil {
			if t.Year() == 0 {
				t = t.AddDate(time.Now().In(loc).Year(), 0, 0)
			}
			return t, true
		}
	}
	return time.Time{}, false
}
