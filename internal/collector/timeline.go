package collector

import (
	"sort"
	"strings"
	"time"
)

const timelineEventMaxItems = 500 // 攻击时间线最多保留的事件数（保留最近的）

// flexTimeLayouts 各来源（Web 日志 / 系统日志 / syslog / RFC3339…）可能出现的时间格式。
var flexTimeLayouts = []string{
	"2006-01-02 15:04:05", "2006/01/02 15:04:05",
	"02/Jan/2006:15:04:05 -0700", "02/Jan/2006:15:04:05",
	time.RFC3339, "2006-01-02T15:04:05",
	"2006-01-02 15:04", "Jan 2 15:04:05", "Jan  2 15:04:05",
}

// parseFlexTime 尝试用多种常见格式解析时间字符串；syslog 等无年份格式补为当年。
func parseFlexTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, l := range flexTimeLayouts {
		if t, err := time.Parse(l, s); err == nil {
			if t.Year() == 0 {
				t = t.AddDate(time.Now().Year(), 0, 0)
			}
			return t, true
		}
	}
	return time.Time{}, false
}

func firstReasonOf(rs []string) string {
	if len(rs) > 0 {
		return rs[0]
	}
	return ""
}

// BuildTimeline 把各采集结果中带时间戳的痕迹聚合为统一攻击时间线（按时间升序，还原攻击链）。
// 文件落地与 Web 攻击本身已是筛选过的可疑项，全部纳入；日志/账号/进程只纳入高危/可疑项。
func BuildTimeline(r *ScanResult) []TimelineEvent {
	if r == nil {
		return nil
	}
	var evs []TimelineEvent
	add := func(unix int64, tstr, kind, summary, detail string, lvl RiskLevel) {
		evs = append(evs, TimelineEvent{Time: tstr, Unix: unix, Kind: kind, Summary: summary, Detail: detail, RiskLevel: lvl})
	}
	risk := func(l RiskLevel) bool { return l == RiskHigh || l == RiskMedium }

	for _, f := range r.FileTimeline {
		// mtime 被判定不可信时改用 ctime/创建时间入线。否则这条事件会落在时间线的错误位置，
		// 分析员按一个伪造的时间去关联日志、划定入侵窗口，结论会整体偏掉——攻击者改时间戳
		// 图的正是这个效果。原 mtime 保留在 detail 里，便于回溯篡改动作本身。
		if f.Timestomp && f.TrustUnix > 0 {
			add(f.TrustUnix, f.TrustTime, "文件落地", f.Name,
				f.Path+"（mtime 显示 "+f.ModTime+"，疑似被篡改；此处按"+f.TrustSource+"排列）", f.RiskLevel)
			continue
		}
		// 无时间的条目不进时间轴。文件时间线里现在有「采集受限声明」这类条目
		// （如计划任务目录在非管理员下读不到），它们描述的是一个采集缺口而不是
		// 一次文件改动，没有真实的时间位置：ModUnix=0 会让它排到 1970 年的最前端，
		// 而下面的截断恰好从最前端丢——事件一超上限，最该被看到的声明第一个消失。
		// 这类条目在「文件时间线」表格里完整呈现，不需要在时间轴上占一个假位置。
		if f.ModUnix <= 0 {
			continue
		}
		add(f.ModUnix, f.ModTime, "文件落地", f.Name, f.Path, f.RiskLevel)
	}
	for _, w := range r.WebLogs {
		if t, ok := parseFlexTime(w.LastTime); ok {
			add(t.Unix(), t.Format("2006-01-02 15:04:05"), "Web攻击", w.ClientIP, w.SamplePath, w.RiskLevel)
		} else {
			add(0, w.LastTime, "Web攻击", w.ClientIP, w.SamplePath, w.RiskLevel)
		}
	}
	for _, e := range r.EventLogs {
		if !risk(e.RiskLevel) {
			continue
		}
		if t, ok := parseFlexTime(e.Time); ok {
			add(t.Unix(), t.Format("2006-01-02 15:04:05"), "日志事件", e.Category, e.Detail, e.RiskLevel)
		}
	}
	for _, a := range r.Accounts {
		if !risk(a.RiskLevel) {
			continue
		}
		if t, ok := parseFlexTime(a.LastChange); ok {
			add(t.Unix(), t.Format("2006-01-02 15:04:05"), "账号", a.Username, firstReasonOf(a.RiskReasons), a.RiskLevel)
		}
	}
	for _, p := range r.Processes {
		if !risk(p.RiskLevel) || p.CreateTime <= 0 {
			continue
		}
		t := time.UnixMilli(p.CreateTime)
		add(t.Unix(), t.Format("2006-01-02 15:04:05"), "进程", p.Name, p.Exe, p.RiskLevel)
	}

	sort.SliceStable(evs, func(i, j int) bool { return evs[i].Unix < evs[j].Unix })
	if len(evs) > timelineEventMaxItems {
		evs = evs[len(evs)-timelineEventMaxItems:] // 保留时间最近的
	}
	return evs
}
