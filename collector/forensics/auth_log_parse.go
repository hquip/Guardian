package forensics

import (
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// AnalyzeTextAuthLogs scores authentication records supplied by a read-only source.
func AnalyzeTextAuthLogs(files []string, cutoff time.Time, read func(string) ([]string, error)) []model.EventLogItem {
	out := collectTextAuth(files, cutoff, model.SourceScope{}, read)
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

func collectTextAuth(files []string, cutoff time.Time, src model.SourceScope, read func(string) ([]string, error)) []model.EventLogItem {
	var out []model.EventLogItem
	failCount := 0
	failures := shared.FailureTimes{}
	var lastFailTime, lastFailDetail string
	var success, sudoN, userN int
	readAny, unreadable := false, false

	for _, f := range files {
		lines, err := read(f)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			unreadable = true
			src.Record(f, model.SourceNoPermission, len(lines), "无法完整读取认证日志："+err.Error())
		} else {
			readAny = true
			src.Read(f, len(lines), "")
		}
		for _, line := range lines {
			ts, evtTime := parseAuthTime(line)
			if !evtTime.IsZero() && evtTime.Before(cutoff) {
				continue
			}
			low := strings.ToLower(line)
			switch {
			case sudoAuthLogLine(line):
				if sudoN < 40 {
					var r shared.RiskAccumulator
					r.Add(10, "sudo 执行命令")
					out = append(out, newAuthEvent(ts, "sudo 提权命令", line, r))
				}
				sudoN++
			case strings.Contains(line, "Accepted "):
				if success < 40 {
					var r shared.RiskAccumulator
					r.Add(15, "SSH 登录成功")
					if strings.Contains(line, "publickey") {
						r.Add(10, "SSH 免密公钥登录（核实是否为后门公钥）")
					}
					out = append(out, newAuthEvent(ts, "SSH 登录成功", line, r))
				}
				success++
			case strings.Contains(low, "failed password"), strings.Contains(low, "authentication failure"), strings.Contains(line, "Invalid user"):
				failCount++
				lastFailTime, lastFailDetail = ts, line
				failures.Add(shared.EventLoginIdentity(line), evtTime)
			case strings.Contains(low, "new user:") && strings.Contains(low, "useradd"):
				if userN < 20 {
					var r shared.RiskAccumulator
					r.Add(40, "auth 日志记录到新建用户/用户组")
					out = append(out, newAuthEvent(ts, "新建用户", line, r))
				}
				userN++
			}
		}
	}

	if !readAny {
		const source = "文本认证日志(/var/log/auth.log, /var/log/secure)"
		if unreadable {
			src.NoPermission(source, "发现认证日志，但没有来源可完整读取")
		} else {
			src.NotFound(source, "本机未发现文本认证日志")
		}
	}
	if failCount > 0 {
		var r shared.RiskAccumulator
		switch {
		case failCount >= 20:
			r.Add(70, strconv.Itoa(failCount)+" 次登录失败（疑似暴力破解）")
		case failCount >= 5:
			r.Add(40, strconv.Itoa(failCount)+" 次登录失败（疑似口令尝试）")
		default:
			r.Add(15, strconv.Itoa(failCount)+" 次登录失败")
		}
		event := newAuthEvent(lastFailTime, "登录失败 / 爆破", lastFailDetail, r)
		event.LoginFailures = failures.Bursts()
		out = append(out, event)
	}
	return out
}

func sudoAuthLogLine(line string) bool {
	prefix, _, ok := strings.Cut(line, "COMMAND=")
	if !ok {
		return false
	}
	for token := range strings.FieldsSeq(prefix) {
		isSudo := token == "sudo:"
		if strings.HasPrefix(token, "sudo[") && strings.HasSuffix(token, "]:") {
			pid := strings.TrimSuffix(strings.TrimPrefix(token, "sudo["), "]:")
			isSudo = pid != "" && strings.Trim(pid, "0123456789") == ""
		}
		_, prefix, _ = strings.Cut(prefix, token)
		if !isSudo {
			continue
		}
		message, _, _ := strings.Cut(prefix, ";")
		message = strings.ToLower(message)
		for _, denial := range []string{
			"not in sudoers", "command not allowed", "authentication failure",
			"incorrect password attempt", "not allowed to execute", "not allowed to run sudo",
			"not allowed to run on", "a password is required", "no password was provided",
		} {
			if strings.Contains(message, denial) {
				return false
			}
		}
		return true
	}
	return false
}

func newAuthEvent(ts, cat, detail string, r shared.RiskAccumulator) model.EventLogItem {
	it := model.EventLogItem{Time: ts, Channel: "auth.log", Category: cat, Detail: shared.CleanLine(detail)}
	it.RiskLevel, it.RiskScore, it.RiskReasons = r.Result()
	return it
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
