package shared

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"guardian/model"
)

type FailureTimes map[model.LoginIdentity][]time.Time

func (f FailureTimes) Add(id model.LoginIdentity, at time.Time) {
	if !at.IsZero() && (id.IP.IsValid() || id.User != "") {
		f[id] = append(f[id], at)
	}
}

func (f FailureTimes) Bursts() []model.LoginFailure {
	out := []model.LoginFailure{}
	for id, times := range f {
		sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
		for start, at := range times {
			end := start + MinBruteFailures - 1
			if end >= len(times) {
				break
			}
			if times[end].Sub(at) > CorrelationWindow {
				continue
			}
			if len(out) > 0 {
				prev := &out[len(out)-1]
				if prev.Identity == id && !at.After(prev.Last) && times[end].Sub(prev.First) <= CorrelationWindow {
					prev.Last = times[end]
					continue
				}
			}
			out = append(out, model.LoginFailure{Identity: id, First: at, Qualified: times[end], Last: times[end]})
		}
	}
	return out
}

func CorrelationIP(raw string) netip.Addr {
	ip, err := netip.ParseAddr(strings.Trim(raw, `[](),"'`))
	if err != nil {
		return netip.Addr{}
	}
	return ip.Unmap().WithZone("")
}

func EventLoginIdentity(detail string) model.LoginIdentity {
	var id model.LoginIdentity
	if m := sshIdentity.FindStringSubmatch(detail); m != nil {
		if m[1] != "" {
			return model.LoginIdentity{IP: CorrelationIP(m[2]), User: m[1]}
		}
		return model.LoginIdentity{IP: CorrelationIP(m[4]), User: m[3]}
	}
	detail = strings.TrimSpace(detail)
	if user, rest, ok := strings.Cut(detail, " @ "); ok {
		fields := strings.Fields(rest)
		if len(fields) > 0 {
			id.IP = CorrelationIP(fields[0])
		}
		id.User = user
		return id
	}
	for _, match := range correlationField.FindAllStringSubmatch(detail, -1) {
		key, _, _ := strings.Cut(strings.TrimLeft(match[0], " ,\t"), "=")
		value := strings.Trim(match[1], `"'`)
		switch strings.ToLower(key) {
		case "addr", "rhost", "ip":
			if ip := CorrelationIP(value); ip.IsValid() {
				id.IP = ip
			}
		case "actor", "acct", "ruser", "user", "name":
			if value != "" && value != "?" && (id.User == "" || key == "actor") {
				id.User = value
			}
		}
	}
	fields := strings.Fields(detail)
	if !id.IP.IsValid() && len(fields) > 0 {
		id.IP = CorrelationIP(fields[0])
		if id.IP.IsValid() && id.User == "" && len(fields) > 1 && fields[1] != "失败" && fields[1] != "成功登录" {
			id.User = fields[1]
		}
	}
	return id
}

func CorrelationTime(event model.EventLogItem) time.Time {
	for _, value := range []string{strings.TrimSpace(event.Time), strings.TrimSpace(event.Detail)} {
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02T15:04:05", "2006-01-02 15:04"} {
			candidate := value
			if layout == time.RFC3339Nano {
				candidate, _, _ = strings.Cut(candidate, " ")
			} else if len(candidate) > len(layout) {
				candidate = candidate[:len(layout)]
			}
			if at, err := time.ParseInLocation(layout, candidate, time.Local); err == nil {
				return at
			}
		}
	}
	return time.Time{}
}

func FailureInWindow(b model.LoginFailure, at time.Time) bool {
	return !at.IsZero() && !at.Before(b.Qualified) && at.Sub(b.Last) <= CorrelationWindow
}

func FailureMatches(b model.LoginFailure, id model.LoginIdentity, at time.Time) bool {
	return FailureInWindow(b, at) && b.Identity.IP.IsValid() && id.IP.IsValid() && b.Identity.IP == id.IP &&
		(b.Identity.User == "" || id.User == "" || b.Identity.User == id.User)
}

var (
	sshIdentity      = regexp.MustCompile(`(?i)(?:Failed \S+|Accepted \S+) for (?:invalid user )?(\S+) from (\S+)|Invalid user (\S+) from (\S+)`)
	correlationField = regexp.MustCompile(`(?:^|[\s,])(?i:addr|rhost|ip|acct|ruser|user|actor|name)=("[^"]*"|[^\s,]+)`)
)

const (
	CorrelationWindow = 24 * time.Hour
	MinBruteFailures  = 5
)
