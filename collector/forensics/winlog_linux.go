//go:build linux

package forensics

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
	"guardian/rules"
)

// CollectEventLogs 在 Linux 上做「日志/痕迹审计」：解析 auth.log/secure 的登录与提权记录、
// 各用户 .bash_history 里的可疑命令，以及 wtmp/btmp 登录会话取证，统一汇入跨平台的 EventLogs 维度。
// days 控制时间窗（用户在 Web 端可选 7/30/90 天）。
func CollectEventLogs(days int) []model.EventLogItem {
	return CollectEventLogsObserved(days, nil)
}

func CollectEventLogsObserved(days int, observe rules.SigmaObserver) []model.EventLogItem {
	var out []model.EventLogItem
	out = append(out, collectAuthLog(days, observe)...)
	out = append(out, collectBashHistory()...)
	out = append(out, CollectLoginSessions(days)...)
	out = append(out, collectAuditLog(days, observe)...)
	out = append(out, collectJournalAuth(days, observe)...)
	SortLinuxEventLogs(out)
	out = ApplyEventLogCap(out, EventLogMaxLinux)

	// 以下两项在上面的条数上限之外追加，与 Windows 侧 CollectEventLogs 的处理一致。
	//
	// 理由是量级不对等：认证日志能有几万条，而这两项只报命中判定的那几条。混进去
	// 参与排序截断，等于让爆破日志把它们整批挤掉——而它们恰恰是最难替代的物证。
	// 回收站删除记录不传 days 也是同一类考虑：它不是滚动日志，一个在时间窗之前被删、
	// 之后再没出现过的攻击工具正是「清理完成」的形态，按时间窗裁会把最该看的那条裁掉。
	out = append(out, CollectTrashRecords()...)
	// USB 接入历史同样不传 days。它还多一层：这一维度必定带一条「采集范围」声明，
	// 说明 Linux 的内核日志会轮转、「查不到」不等于「没插过」。那条声明是 0 分的，
	// 放进上面的排序里必然垫底、必然被截掉——而它正是读懂这个维度所需的第一句话。
	out = append(out, CollectUSBHistoryLinux()...)

	if out == nil {
		return []model.EventLogItem{}
	}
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

// collectAuthLog 解析 SSH/sudo 认证日志：登录成功、登录失败（聚合判爆破）、sudo 提权、新建用户。
// days 控制回溯时间窗：仅统计最近 days 天内的事件（兼容 ISO8601 与传统 syslog 时间戳）。
func collectAuthLog(days int, observers ...rules.SigmaObserver) []model.EventLogItem {
	files := []string{
		"/var/log/auth.log", "/var/log/auth.log.1",
		"/var/log/secure", "/var/log/secure.1",
	}
	return collectTextAuth(files, time.Now().AddDate(0, 0, -shared.NormDays(days)), shared.SourceFor(model.DimLogAudit, shared.PartSysLog), shared.ScanLinuxLines, observers...)
}

func collectTextAuth(files []string, cutoff time.Time, src model.SourceScope, read func(string) ([]string, error), observers ...rules.SigmaObserver) []model.EventLogItem {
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
			for _, observe := range observers {
				observeSigmaAuth(observe, line, ts, f)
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

// collectBashHistory 扫描各用户 shell 历史，提取含高危特征（反弹 shell/编码执行/下载执行/挖矿）的命令。
func collectBashHistory() []model.EventLogItem {
	var out []model.EventLogItem
	for _, home := range shared.LinuxHomeDirs() {
		user := filepath.Base(home)
		for _, name := range []string{".bash_history", ".zsh_history", ".sh_history"} {
			cnt := 0
			for _, line := range shared.ReadLinuxLines(filepath.Join(home, name)) {
				t := strings.TrimSpace(line)
				if t == "" || strings.HasPrefix(t, "#") {
					continue
				}
				low := strings.ToLower(t)
				hit, ok := shared.MatchAny(low, shared.SuspiciousCmd)
				if !ok {
					if hit, ok = shared.MatchAny(low, shared.MinerNames); !ok {
						continue
					}
				}
				if cnt >= 20 {
					break
				}
				cnt++
				var r shared.RiskAccumulator
				r.Add(45, "历史命令含高危特征: "+strings.TrimSpace(hit))
				it := model.EventLogItem{Channel: "bash_history", Category: "可疑历史命令", Detail: "[" + user + "] " + shared.RedactCloudMetadataCommand(t)}
				it.RiskLevel, it.RiskScore, it.RiskReasons = r.Result()
				out = append(out, it)
			}
		}
	}
	return out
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
