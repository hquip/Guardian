package shared

import (
	"net/netip"
	"sort"
	"strings"
	"time"

	"guardian/model"
)

func EventCategoryContains(category string, values ...string) bool {
	for _, value := range values {
		if strings.Contains(category, value) {
			return true
		}
	}
	return false
}

func WinLogonIdentity(detail string) (account string, ip netip.Addr) {
	fields := strings.SplitN(detail, "；", 3)
	if strings.HasPrefix(detail, "来源IP=") {
		fields = strings.SplitN(detail, "；", 4)
		fields = fields[:min(len(fields), 3)]
	}
	for _, field := range fields {
		if value, ok := strings.CutPrefix(field, "登录账号="); ok {
			account = strings.ToLower(strings.TrimSpace(value))
		}
		if value, ok := strings.CutPrefix(field, "来源IP="); ok {
			ip, _ = netip.ParseAddr(strings.TrimSpace(value))
			ip = ip.Unmap()
			if ip.IsUnspecified() || ip.IsLoopback() {
				ip = netip.Addr{}
			}
		}
	}
	return account, ip
}

const WinLogonTimeLayout = "2006-01-02 15:04:05"

func WinLogonTime(stamp string) time.Time {
	t, _ := time.Parse(WinLogonTimeLayout, stamp)
	return t
}

func WinEventDelay(a, b model.EventLogItem, window time.Duration) (possible, known bool) {
	start, end := WinLogonTime(a.Time), WinLogonTime(b.Time)
	if start.IsZero() || end.IsZero() {
		return true, false
	}
	delta := end.Sub(start)
	return delta >= 0 && delta <= window, true
}

func IsWindowsBruteForce(e model.EventLogItem) bool {
	return e.EventID == 4625 && e.RiskScore >= 40 ||
		e.EventID != 4625 && EventCategoryContains(e.Category, "爆破") && e.RiskScore >= RiskMediumMin
}

func WindowsLogonPair(failures, successes []model.EventLogItem) (model.EventLogItem, model.EventLogItem, int) {
	var first, second model.EventLogItem
	best := 0
	for _, success := range successes {
		suser, sip := WinLogonIdentity(success.Detail)
		at := WinLogonTime(success.Time)
		for _, failure := range failures {
			if len(failure.WinFailures) > 0 && !at.IsZero() {
				end := sort.Search(len(failure.WinFailures), func(i int) bool {
					return failure.WinFailures[i].After(at)
				})
				if end < MinBruteFailures || at.Sub(failure.WinFailures[end-MinBruteFailures]) > 30*time.Minute {
					continue
				}
				failure.Time = failure.WinFailures[end-1].Format(WinLogonTimeLayout)
			}
			possible, timed := WinEventDelay(failure, success, 30*time.Minute)
			if !possible {
				continue
			}
			fuser, fip := WinLogonIdentity(failure.Detail)
			bothIPs, bothUsers := fip.IsValid() && sip.IsValid(), fuser != "" && suser != ""
			if bothIPs && fip != sip || bothUsers && fuser != suser {
				continue
			}
			score := 35
			if timed && (bothIPs || bothUsers) && (failure.RiskScore == 0 || failure.RiskScore >= RiskMediumMin) {
				score = 80
			}
			if score > best {
				first, second, best = failure, success, score
			}
		}
	}
	return first, second, best
}

func RelatedWindowsLogons(events, candidates []model.EventLogItem) []model.EventLogItem {
	type logonKey struct{ category, account, ip string }
	key := func(e model.EventLogItem) logonKey {
		account, ip := WinLogonIdentity(e.Detail)
		return logonKey{e.Category, account, ip.String()}
	}
	var failures []model.EventLogItem
	reported := map[logonKey]string{}
	for _, e := range events {
		if IsWindowsBruteForce(e) {
			failures = append(failures, e)
		}
		if e.EventID == 4624 {
			reported[key(e)] = e.Time
		}
	}
	var related []model.EventLogItem
	seen := map[logonKey]bool{}
	for _, e := range candidates {
		k := key(e)
		if seen[k] {
			continue
		}
		if _, _, score := WindowsLogonPair(failures, []model.EventLogItem{e}); score < RiskHighMin {
			continue
		}
		seen[k] = true
		if stamp, ok := reported[k]; ok && stamp == e.Time {
			continue
		}
		related = append(related, e)
		if len(related) == 20 {
			break
		}
	}
	return related
}
