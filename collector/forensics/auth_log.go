package forensics

import (
	"os"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func collectTextAuth(files []string, cutoff time.Time, src model.SourceScope, visit func(string, func(string) bool) (int, error), observers ...func(string, string, string)) []model.EventLogItem {
	var out []model.EventLogItem
	failCount := 0
	failures := shared.FailureTimes{}
	var lastFailTime, lastFailDetail string
	var success, sudoN, userN int
	readAny, unreadable := false, false

	for _, f := range files {
		n, err := visit(f, func(line string) bool {
			ts, evtTime := parseAuthTime(line)
			if !evtTime.IsZero() && evtTime.Before(cutoff) {
				return true
			}
			for _, observe := range observers {
				observe(line, ts, f)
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
			return true
		})
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			unreadable = true
			src.Record(f, model.SourceNoPermission, n, "无法完整读取认证日志："+err.Error())
		} else {
			readAny = true
			src.Read(f, n, "")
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
