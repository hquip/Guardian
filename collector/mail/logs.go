package mail

import (
	"compress/gzip"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"guardian/collector/shared"
)

type logWindow struct {
	now, cutoff time.Time
}

type logRow struct {
	path, text string
	at         time.Time
}

func sortLogRows(rows []logRow) {
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].at.Before(rows[j].at) })
}

var (
	isoLogTime = regexp.MustCompile(`^\[?(\d{4}[-/]\d\d[-/]\d\d[ T]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?)`)
	sysLogTime = regexp.MustCompile(`^(?:<\d+>)?([A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)`)
	webLogTime = regexp.MustCompile(`\[(\d{1,2}/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d(?: [+-]\d{4})?)\]`)
	bracketIP  = regexp.MustCompile(`\[([\da-fA-F:.]+)\]`)
)

func (w logWindow) stamp(s string, zone *time.Location) time.Time {
	if m := isoLogTime.FindStringSubmatch(s); m != nil {
		value := m[1]
		if t, ok := shared.ParseFlexTimeInLocation(value, zone); ok {
			return t
		}
		for _, layout := range []string{"2006-01-02T15:04:05-0700", "2006-01-02 15:04:05Z07:00", "2006-01-02 15:04:05-0700"} {
			if at, err := time.Parse(layout, value); err == nil {
				return at
			}
		}
	}
	if m := sysLogTime.FindStringSubmatch(s); m != nil {
		now := w.now.In(zone)
		for _, year := range []int{now.Year(), now.Year() - 1} {
			at, err := time.ParseInLocation("2006 Jan 2 15:04:05", fmt.Sprintf("%d %s", year, m[1]), zone)
			if err == nil && !at.After(now.Add(24*time.Hour)) {
				return at
			}
		}
	}
	if m := webLogTime.FindStringSubmatch(s); m != nil {
		if t, ok := shared.ParseFlexTimeInLocation(m[1], zone); ok {
			return t
		}
	}
	return time.Time{}
}

func (c *mailCheck) readLog(path string) ([]byte, bool) {
	if !strings.HasSuffix(strings.ToLower(path), ".gz") {
		return c.read(path, logLimit, true)
	}
	if _, ok := c.stat(path, false); !ok {
		return nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		c.fileError(path, err)
		return nil, false
	}
	defer f.Close()
	z, err := gzip.NewReader(io.LimitReader(f, logLimit+1))
	if err != nil {
		c.fileError(path, err)
		return nil, false
	}
	defer z.Close()
	b, err := io.ReadAll(io.LimitReader(z, logLimit+1))
	if err != nil && err != io.ErrUnexpectedEOF {
		c.fileError(path, err)
		return nil, false
	}
	if len(b) > logLimit || err == io.ErrUnexpectedEOF {
		c.src.HitLimit(path, min(len(b), logLimit), "达到压缩日志读取上限或压缩日志不完整")
		if len(b) > logLimit {
			b = b[:logLimit]
		}
		if i := strings.LastIndexByte(string(b), '\n'); i >= 0 {
			b = b[:i+1]
		} else {
			return nil, false
		}
	} else {
		c.src.Read(path, len(b), "")
	}
	return b, true
}

func (c *mailCheck) logRows(path string, w logWindow, zone *time.Location, visit func(logRow), header func(string)) {
	b, ok := c.readLog(path)
	if !ok {
		return
	}
	var unknown int
	for line := range strings.SplitSeq(string(b), "\n") {
		if shared.ScanAborted() {
			return
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if header != nil {
				header(line)
			}
			continue
		}
		at := w.stamp(line, zone)
		if at.IsZero() && !w.cutoff.IsZero() {
			unknown++
			continue
		}
		if !at.IsZero() && at.Before(w.cutoff) {
			continue
		}
		visit(logRow{path: path, text: line, at: at})
	}
	if unknown != 0 {
		c.src.Unavailable(path, fmt.Sprintf("%d 行时间无法识别，未纳入时间窗口", unknown))
	}
}

func ipKey(s string) string {
	if ip, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return ip.Unmap().String()
	}
	return ""
}

const (
	authThreshold = 10
	burstDuration = time.Hour
	sendThreshold = 50
)

type signal struct {
	logRow
	key, kind string
	count     int
}

type mailSignals struct {
	check   *mailCheck
	signals []signal
	limited bool
}

func (s *mailSignals) add(row logRow, key, kind string, count int) {
	if key == "" || row.at.IsZero() {
		return
	}
	if len(s.signals) == walkLimit {
		if !s.limited {
			s.check.src.HitLimit(s.check.product+" 日志关联", len(s.signals), "达到关联事件数量上限")
			s.limited = true
		}
		return
	}
	row.text = ""
	s.signals = append(s.signals, signal{logRow: row, key: key, kind: kind, count: count})
}

type burstState struct {
	rows  []signal
	count int
}

func (b *burstState) expire(at time.Time) {
	for len(b.rows) > 0 && at.Sub(b.rows[0].at) > burstDuration {
		b.count -= b.rows[0].count
		b.rows = b.rows[1:]
	}
}

func (s *mailSignals) report() {
	sort.SliceStable(s.signals, func(i, j int) bool {
		return s.signals[i].at.Before(s.signals[j].at)
	})
	states := make(map[[2]string]burstState)
	for _, sig := range s.signals {
		if sig.kind == "success" {
			key := [2]string{"auth", sig.key}
			state := states[key]
			state.expire(sig.at)
			if state.count >= authThreshold {
				s.check.event(sig.logRow, "疑似爆破后认证成功", fmt.Sprintf("来源 %s：%d 次认证失败后出现成功", sig.key, state.count), 80)
			}
			delete(states, key)
			continue
		}
		key := [2]string{sig.kind, sig.key}
		state := states[key]
		state.expire(sig.at)
		threshold, label := authThreshold, "认证失败突增"
		switch sig.kind {
		case "relay":
			label = "中继拒绝突增"
		case "sent":
			threshold, label = sendThreshold, "发信突增"
		}
		if state.count < threshold && state.count+sig.count >= threshold {
			s.check.event(sig.logRow, label, fmt.Sprintf("%s：一小时内至少 %d 次", sig.key, threshold), 45)
		}
		state.count += sig.count
		state.rows = append(state.rows, sig)
		states[key] = state
	}
}
