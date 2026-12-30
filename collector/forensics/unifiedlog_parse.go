package forensics

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

var errMacEventLimit = errors.New("达到 macOS 日志记录上限")

type unifiedLogEntry struct {
	Time    string `json:"timestamp"`
	Process string `json:"processImagePath"`
	Message string `json:"eventMessage"`
}

var macSSHFailure = regexp.MustCompile("(?i)failed (?:password|publickey|keyboard-interactive(?:/pam)?) for (?:invalid user )?([^[:space:]]+) from ([^[:space:]]+)")
var macSSHInvalid = regexp.MustCompile("(?i)invalid user ([^[:space:]]+) from ([^[:space:]]+)")

func macEvent(channel, stamp, category, detail string, score int, reason string) model.EventLogItem {
	e := model.EventLogItem{Time: stamp, Channel: channel, Category: category, Detail: detail, RiskScore: score, RiskLevel: shared.LevelFromScore(score)}
	if reason != "" {
		e.RiskReasons = []string{reason}
	}
	return e
}

func parseUnifiedTime(stamp string) time.Time {
	for _, layout := range []string{"2006-01-02 15:04:05.999999999-0700", time.RFC3339Nano} {
		if t, err := time.Parse(layout, stamp); err == nil {
			return t
		}
	}
	return time.Time{}
}

type macSSHAttempts struct {
	first, last    string
	count, invalid int
}

func parseUnifiedLog(r io.Reader, limit int) ([]model.EventLogItem, int, error) {
	const channel = "macOS Unified Log"
	var out []model.EventLogItem
	var count, bad int
	var size int
	var failure error
	bursts := map[model.LoginIdentity]*macSSHAttempts{}
	failedLogins, invalidUsers := shared.FailureTimes{}, shared.FailureTimes{}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 65536), 1<<20)
	for scanner.Scan() {
		size += len(scanner.Bytes()) + 1
		if size > 64<<20 {
			failure = errMacEventLimit
			break
		}
		if len(strings.TrimSpace(scanner.Text())) == 0 {
			continue
		}
		var row unifiedLogEntry
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil {
			bad++
			continue
		}
		if row.Message == "" || row.Process == "" {
			continue
		}
		if count >= limit {
			failure = errMacEventLimit
			break
		}
		count++
		proc := strings.ToLower(path.Base(row.Process))
		text := strings.ToLower(row.Message)
		stamp := row.Time
		at := parseUnifiedTime(stamp)
		if !at.IsZero() {
			stamp = at.Local().Format("2006-01-02 15:04:05")
		}
		add := func(category string, score int, reason string) {
			detail := shared.CleanLine(row.Message)
			if len(detail) > 2048 {
				detail = strings.ToValidUTF8(detail[:2048], "") + "…"
			}
			out = append(out, macEvent(channel, stamp, category, proc+": "+detail, score, reason))
		}
		switch {
		case proc == "sshd" || proc == "sshd-session" || proc == "sshd-auth":
			if strings.HasPrefix(text, "accepted ") && strings.Contains(text, " from ") {
				add("SSH 登录成功", 30, "远程 SSH 认证成功")
				break
			}
			match := macSSHFailure.FindStringSubmatch(row.Message)
			invalid := match == nil
			if invalid {
				match = macSSHInvalid.FindStringSubmatch(row.Message)
			}
			if match == nil {
				break
			}
			ip, err := netip.ParseAddr(match[2])
			if err != nil {
				add("SSH 登录失败", 30, "SSH 认证失败")
				break
			}
			key := model.LoginIdentity{IP: ip.Unmap(), User: match[1]}
			b := bursts[key]
			if b == nil {
				b = &macSSHAttempts{first: stamp}
				bursts[key] = b
			}
			b.last = stamp
			if invalid {
				b.invalid++
				invalidUsers.Add(key, at)
			} else {
				b.count++
				failedLogins.Add(key, at)
			}
		case proc == "sudo":
			prefix, cmd, hasCommand := strings.Cut(row.Message, "COMMAND=")
			prefix = strings.ToLower(prefix)
			switch {
			case strings.Contains(prefix, "incorrect password") || strings.Contains(prefix, "authentication failure") || strings.Contains(prefix, "not in sudoers") || strings.Contains(prefix, "command not allowed") || strings.Contains(prefix, "a password is required"):
				add("sudo 认证或授权失败", 35, "sudo 提权请求未获授权")
			case hasCommand:
				score := 30
				reason := "通过 sudo 执行命令"
				if hit := shared.MacSuspiciousCommand(cmd); hit != "" {
					score, reason = 75, hit
				}
				add("sudo 特权命令", score, reason)
			}
		case proc == "tccd":
			switch {
			case strings.Contains(text, "authreq_result") && strings.Contains(text, "authvalue=0,"):
				add("TCC 请求拒绝", 15, "隐私权限检查未通过；不代表权限数据库被修改")
			case strings.Contains(text, "authreq_result") && strings.Contains(text, "authvalue=2,"):
				add("TCC 请求允许", 15, "隐私权限检查通过；不代表新授权")
			}
		case proc == "syspolicyd" || strings.HasPrefix(proc, "xprotect"):
			if strings.Contains(text, "assessment denied") || strings.Contains(text, "assessment: denied") ||
				strings.Contains(text, "was blocked") || strings.Contains(text, "blocked by") ||
				strings.Contains(text, "malware detected") || strings.Contains(text, "verdict=deny") {
				add("Gatekeeper / XProtect 拦截", 65, "系统安全策略或恶意软件防护拦截")
			}
		case proc == "loginwindow" || proc == "authd" || proc == "securityd" || proc == "screensharingd":
			if strings.Contains(text, "authentication failed") || strings.Contains(text, "authentication failure") || strings.Contains(text, "login failed") {
				add("macOS 认证失败", 30, "登录或授权失败")
			}
		}
		if proc != "sudo" && proc != "tccd" && (proc == "launchd" || strings.Contains(text, "command=")) {
			if hit := shared.MacSuspiciousCommand(row.Message); hit != "" {
				add("macOS 可疑命令", 75, hit)
			}
		}
	}
	type countedBurst struct {
		model.LoginFailure
		count int
	}
	qualified := map[model.LoginIdentity]countedBurst{}
	for _, times := range []shared.FailureTimes{failedLogins, invalidUsers} {
		for _, burst := range times.Bursts() {
			current := qualified[burst.Identity]
			if burst.Last.After(current.Last) || burst.Last.Equal(current.Last) && burst.First.Before(current.First) {
				stamps := times[burst.Identity]
				first := sort.Search(len(stamps), func(i int) bool { return !stamps[i].Before(burst.First) })
				end := sort.Search(len(stamps), func(i int) bool { return stamps[i].After(burst.Last) })
				qualified[burst.Identity] = countedBurst{burst, end - first}
			}
		}
	}
	for identity, b := range bursts {
		category, score := "SSH 登录失败", 30
		n := max(b.count, b.invalid)
		stamp := b.last
		detail := fmt.Sprintf("%s / %s：%d 次失败（首次 %s）", identity.IP, identity.User, n, b.first)
		if burst, ok := qualified[identity]; ok {
			category, score = "SSH 疑似爆破", 75
			stamp = burst.Last.Local().Format("2006-01-02 15:04:05")
			detail = fmt.Sprintf("%s / %s：%d 次失败（最近一轮爆破：%s 至 %s）", identity.IP, identity.User, burst.count,
				burst.First.Local().Format("2006-01-02 15:04:05"), stamp)
		}
		out = append(out, macEvent(channel, stamp, category, detail, score, "按来源 IP 和账号聚合 SSH 认证失败"))
	}
	if bad != 0 {
		failure = errors.Join(failure, fmt.Errorf("%d 条 NDJSON 记录无法解析", bad))
	}
	return out, count, errors.Join(failure, scanner.Err())
}
