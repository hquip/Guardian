//go:build linux

package forensics

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

type utmpLayout struct {
	recordSize  int
	tvSecOffset int
	timeSize    int
	addrOffset  int
}

type lastlogLayout struct {
	recordSize int
	timeSize   int
	lineOffset int
	hostOffset int
}

func loginLayouts(goarch string) (utmpLayout, lastlogLayout) {
	switch goarch {
	case "arm64", "loong64", "riscv64", "mips64", "mips64le":
		return utmpLayout{recordSize: 400, tvSecOffset: 344, timeSize: 8, addrOffset: 360},
			lastlogLayout{recordSize: 296, timeSize: 8, lineOffset: 8, hostOffset: 40}
	default:
		return utmpLayout{recordSize: 384, tvSecOffset: 340, timeSize: 4, addrOffset: 348},
			lastlogLayout{recordSize: 292, timeSize: 4, lineOffset: 4, hostOffset: 36}
	}
}

func loginSeconds(raw []byte) int64 {
	if len(raw) == 8 {
		return int64(binary.LittleEndian.Uint64(raw))
	}
	return int64(binary.LittleEndian.Uint32(raw))
}

// utmp ut_type 取值（仅用到登录相关）。
const (
	utLoginProcess = 6
	utUserProcess  = 7
	utDeadProcess  = 8
)

type utmpEntry struct {
	typ  uint16
	user string
	line string
	host string
	addr string
	tv   time.Time
}

// utmpStr 截取 C 字符串（遇 NUL 截断）。
func utmpStr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(bytes.TrimSpace(b))
}

// parseUtmp 解析一个 wtmp/btmp/utmp 文件为记录切片。
func parseUtmp(path string) []utmpEntry {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	layout, _ := loginLayouts(runtime.GOARCH)
	return parseUtmpData(data, layout)
}

func parseUtmpData(data []byte, layout utmpLayout) []utmpEntry {
	var out []utmpEntry
	for off := 0; off+layout.recordSize <= len(data); off += layout.recordSize {
		rec := data[off : off+layout.recordSize]
		var t time.Time
		if sec := loginSeconds(rec[layout.tvSecOffset : layout.tvSecOffset+layout.timeSize]); sec != 0 {
			t = time.Unix(sec, 0)
		}
		out = append(out, utmpEntry{
			typ:  binary.LittleEndian.Uint16(rec[0:2]),
			line: utmpStr(rec[8:40]),
			user: utmpStr(rec[44:76]),
			host: utmpStr(rec[76:332]),
			addr: utmpAddress(rec[layout.addrOffset : layout.addrOffset+net.IPv6len]),
			tv:   t,
		})
	}
	return out
}

func utmpAddress(raw []byte) string {
	var zero [net.IPv6len]byte
	if bytes.Equal(raw, zero[:]) {
		return ""
	}
	if bytes.Equal(raw[4:], zero[4:]) {
		return net.IP(raw[:4]).String()
	}
	return net.IP(raw).String()
}

func (e utmpEntry) source() string {
	if e.addr != "" {
		return e.addr
	}
	return e.host
}

// loginIsPublicIP 判断来源是否为公网 IP（内网/环回/链路本地/非 IP 主机名均视为非公网）。
func loginIsPublicIP(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return false
	}
	return true
}

// CollectLoginSessions 解析登录会话取证（并入「日志审计」维度）：
//   - wtmp：成功登录会话明细 + 成功来源 IP 聚合（外部 IP 升级关注）
//   - btmp：失败登录按来源 IP 聚合 TopN（爆破来源定位，比单一总数更可操作）
//   - utmp：当前在线会话
//
// days 控制回溯时间窗（用户在 Web 端可选 7/30/90 天）。
func CollectLoginSessions(days int) []model.EventLogItem {
	days = shared.NormDays(days)
	cutoff := time.Now().AddDate(0, 0, -days)
	var out []model.EventLogItem
	out = append(out, analyzeWtmp(cutoff)...)
	out = append(out, analyzeBtmp(cutoff)...)
	out = append(out, analyzeOnline()...)
	out = append(out, CollectLastlog()...)
	return out
}

// CollectLastlog 解析 /var/log/lastlog（按 UID 索引的每用户最后登录），补全登录画像。
func CollectLastlog() []model.EventLogItem {
	data, err := os.ReadFile("/var/log/lastlog")
	if err != nil {
		return nil
	}
	// 解析挪到 trash_parse.go 的 passwdUIDNames：那边同样要把 uid 还原成账号名
	// （挂载点回收站目录名是 .Trash-<uid>），而两份 /etc/passwd 解析将来只会有一份被改。
	uidName := PasswdUIDNames(shared.ReadLinuxLines("/etc/passwd"))
	_, layout := loginLayouts(runtime.GOARCH)
	return parseLastlogData(data, uidName, layout)
}

func parseLastlogData(data []byte, uidName map[int]string, layout lastlogLayout) []model.EventLogItem {
	var out []model.EventLogItem
	for uid := 0; (uid+1)*layout.recordSize <= len(data); uid++ {
		off := uid * layout.recordSize
		rec := data[off : off+layout.recordSize]
		t := loginSeconds(rec[:layout.timeSize])
		if t == 0 {
			continue
		}
		name := uidName[uid]
		if name == "" {
			continue
		}
		host := utmpStr(rec[layout.hostOffset:])
		line := utmpStr(rec[layout.lineOffset:layout.hostOffset])
		var r shared.RiskAccumulator
		r.Add(5, "账号最后登录："+name)
		if loginIsPublicIP(host) {
			r.Add(20, "最后一次从公网 IP 登录："+host)
		}
		it := model.EventLogItem{Time: shared.FmtTime(time.Unix(t, 0)), Channel: "lastlog", Category: "账号最后登录", Detail: name + " @ " + host + " (" + line + ")"}
		it.RiskLevel, it.RiskScore, it.RiskReasons = r.Result()
		out = append(out, it)
	}
	return out
}

type ipStat struct {
	count int
	last  time.Time
	users map[string]bool
}

func (s *ipStat) userList() string {
	names := make([]string, 0, len(s.users))
	for u := range s.users {
		names = append(names, u)
	}
	sort.Strings(names)
	if len(names) > 6 {
		names = append(names[:6], "…")
	}
	return joinComma(names)
}

func (s *ipStat) len() int { return len(s.users) }

func joinComma(ss []string) string {
	out := ""
	for i, s := range ss {
		if i > 0 {
			out += ","
		}
		out += s
	}
	return out
}

// analyzeWtmp 还原成功登录（last）：最近会话明细 + 来源 IP 聚合。
func analyzeWtmp(cutoff time.Time) []model.EventLogItem {
	var out []model.EventLogItem
	ipAgg := map[string]*ipStat{}
	detailN := 0
	for _, f := range []string{"/var/log/wtmp", "/var/log/wtmp.1"} {
		for _, e := range parseUtmp(f) {
			if e.typ != utUserProcess || e.tv.IsZero() || e.tv.Before(cutoff) || e.user == "" {
				continue
			}
			src := e.source()
			if src == "" {
				src = "(本地/控制台)"
			}
			a := ipAgg[src]
			if a == nil {
				a = &ipStat{users: map[string]bool{}}
				ipAgg[src] = a
			}
			a.count++
			a.users[e.user] = true
			if e.tv.After(a.last) {
				a.last = e.tv
			}
			if detailN < 50 {
				detailN++
				var r shared.RiskAccumulator
				r.Add(8, "成功登录会话")
				if e.user == "root" {
					r.Add(15, "root 登录会话（核实是否本人运维）")
				}
				if loginIsPublicIP(src) {
					r.Add(25, "来自公网 IP 的登录（"+src+"），重点核实")
				}
				it := model.EventLogItem{Time: shared.FmtTime(e.tv), Channel: "wtmp", Category: "登录成功会话", Detail: e.user + " @ " + src + " (" + e.line + ")"}
				it.RiskLevel, it.RiskScore, it.RiskReasons = r.Result()
				out = append(out, it)
			}
		}
	}
	for ip, a := range ipAgg {
		if ip == "(本地/控制台)" {
			continue
		}
		var r shared.RiskAccumulator
		r.Add(10, "成功登录来源聚合："+strconv.Itoa(a.count)+" 次，账号["+a.userList()+"]")
		if loginIsPublicIP(ip) {
			r.Add(25, "公网 IP 成功登录，核实是否合法运维来源")
		}
		it := model.EventLogItem{Time: shared.FmtTime(a.last), Channel: "wtmp", Category: "登录来源聚合", Detail: ip + " 成功登录 " + strconv.Itoa(a.count) + " 次"}
		it.RiskLevel, it.RiskScore, it.RiskReasons = r.Result()
		out = append(out, it)
	}
	return out
}

// analyzeBtmp 还原失败登录（lastb）：按来源 IP 聚合 TopN，定位爆破来源。
func analyzeBtmp(cutoff time.Time) []model.EventLogItem {
	ipAgg := map[string]*ipStat{}
	bySource := map[string]shared.FailureTimes{}
	total := 0
	for _, f := range []string{"/var/log/btmp", "/var/log/btmp.1"} {
		for _, e := range parseUtmp(f) {
			if e.tv.IsZero() || e.tv.Before(cutoff) {
				continue
			}
			if e.user == "" && e.source() == "" {
				continue
			}
			total++
			src := e.source()
			if src == "" {
				src = "(未知来源)"
			}
			if bySource[src] == nil {
				bySource[src] = shared.FailureTimes{}
			}
			bySource[src].Add(model.LoginIdentity{IP: shared.CorrelationIP(src), User: e.user}, e.tv)
			a := ipAgg[src]
			if a == nil {
				a = &ipStat{users: map[string]bool{}}
				ipAgg[src] = a
			}
			a.count++
			if e.user != "" {
				a.users[e.user] = true
			}
			if e.tv.After(a.last) {
				a.last = e.tv
			}
		}
	}
	if total == 0 {
		return nil
	}

	type kv struct {
		ip string
		st *ipStat
	}
	ranked := make([]kv, 0, len(ipAgg))
	for ip, a := range ipAgg {
		ranked = append(ranked, kv{ip, a})
	}
	sort.SliceStable(ranked, func(i, j int) bool { return ranked[i].st.count > ranked[j].st.count })
	if len(ranked) > 15 {
		ranked = ranked[:15]
	}

	var out []model.EventLogItem
	for _, e := range ranked {
		var r shared.RiskAccumulator
		switch {
		case e.st.count >= 100:
			r.Add(70, "来源 "+e.ip+" 失败登录 "+strconv.Itoa(e.st.count)+" 次（暴力破解）")
		case e.st.count >= 20:
			r.Add(55, "来源 "+e.ip+" 失败登录 "+strconv.Itoa(e.st.count)+" 次（疑似爆破）")
		case e.st.count >= 5:
			r.Add(35, "来源 "+e.ip+" 失败登录 "+strconv.Itoa(e.st.count)+" 次（口令尝试）")
		default:
			r.Add(15, "来源 "+e.ip+" 失败登录 "+strconv.Itoa(e.st.count)+" 次")
		}
		if e.st.len() > 0 {
			r.Add(10, "尝试账号["+e.st.userList()+"]")
		}
		if loginIsPublicIP(e.ip) {
			r.Add(10, "公网来源")
		}
		it := model.EventLogItem{Time: shared.FmtTime(e.st.last), Channel: "btmp", Category: "失败登录来源(爆破)", Detail: e.ip + " 失败 " + strconv.Itoa(e.st.count) + " 次"}
		it.LoginFailures = bySource[e.ip].Bursts()
		it.RiskLevel, it.RiskScore, it.RiskReasons = r.Result()
		out = append(out, it)
	}
	return out
}

// analyzeOnline 列出当前在线会话（/var/run/utmp）。
func analyzeOnline() []model.EventLogItem {
	var out []model.EventLogItem
	for _, e := range parseUtmp("/var/run/utmp") {
		if e.typ != utUserProcess || e.user == "" {
			continue
		}
		src := e.host
		if src == "" {
			src = "(本地/控制台)"
		}
		var r shared.RiskAccumulator
		r.Add(10, "当前在线会话")
		if loginIsPublicIP(src) {
			r.Add(25, "公网 IP 当前在线（"+src+"），重点核实")
		}
		it := model.EventLogItem{Time: shared.FmtTime(e.tv), Channel: "utmp", Category: "当前在线", Detail: e.user + " @ " + src + " (" + e.line + ")"}
		it.RiskLevel, it.RiskScore, it.RiskReasons = r.Result()
		out = append(out, it)
	}
	return out
}
