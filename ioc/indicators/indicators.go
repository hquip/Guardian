// Package indicators 提供威胁情报（IOC）解析与匹配能力：把操作员导入的
// 文件哈希 / IP / 域名 / 关键词，比对到一次扫描结果上，命中即升为高危。
// 这是企业级应急排查里"已知线索快速定位"的核心环节。
package indicators

import (
	"regexp"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

// Set 是一份归一化后的 IOC 集合。
type Set struct {
	Hashes   map[string]struct{} // 小写 hex（md5/sha1/sha256）
	IPs      map[string]struct{} // 精确 IP
	Domains  map[string]struct{} // 小写域名
	Keywords []string            // 小写关键词（路径 / 命令行子串）
}

// DB is a normalized collection of threat indicators.
type DB = Set

// Stats 是导入 IOC 的数量统计，回传给前端展示。
type Stats struct {
	Hashes   int `json:"hashes"`
	IPs      int `json:"ips"`
	Domains  int `json:"domains"`
	Keywords int `json:"keywords"`
	Total    int `json:"total"`
}

// Empty 判断集合是否为空。
func (s Set) Empty() bool {
	return len(s.Hashes) == 0 && len(s.IPs) == 0 && len(s.Domains) == 0 && len(s.Keywords) == 0
}

// Clone 返回一份深拷贝（各 map / slice 都是新对象）。
//
// Merge 是原地写 map 的，而 Annotate/ApplyWhitelist 会在后台扫描 goroutine 里长时间
// range 同一批 map。调用方必须「先 Clone 再 Merge 再整体替换」，不能就地 Merge 一个
// 已经交给扫描用的集合——并发读写 map 会触发 fatal error，recover 也捕不住。
func (s Set) Clone() Set {
	c := Set{
		Hashes:  make(map[string]struct{}, len(s.Hashes)),
		IPs:     make(map[string]struct{}, len(s.IPs)),
		Domains: make(map[string]struct{}, len(s.Domains)),
	}
	for k := range s.Hashes {
		c.Hashes[k] = struct{}{}
	}
	for k := range s.IPs {
		c.IPs[k] = struct{}{}
	}
	for k := range s.Domains {
		c.Domains[k] = struct{}{}
	}
	if len(s.Keywords) > 0 {
		c.Keywords = append(make([]string, 0, len(s.Keywords)), s.Keywords...)
	}
	return c
}

// Merge 把另一个 IOC 集合并入当前集合（去重），用于「文件 + 远程情报源」叠加。
//
// 注意：原地修改 s 的 map。若 s 可能正被其它 goroutine 读取（如已传给后台扫描的集合），
// 必须先 Clone 再 Merge，见 Clone 的说明。
func (s *Set) Merge(o Set) {
	if s.Hashes == nil {
		s.Hashes = map[string]struct{}{}
	}
	if s.IPs == nil {
		s.IPs = map[string]struct{}{}
	}
	if s.Domains == nil {
		s.Domains = map[string]struct{}{}
	}
	for k := range o.Hashes {
		s.Hashes[k] = struct{}{}
	}
	for k := range o.IPs {
		s.IPs[k] = struct{}{}
	}
	for k := range o.Domains {
		s.Domains[k] = struct{}{}
	}
	seen := make(map[string]bool, len(s.Keywords))
	for _, k := range s.Keywords {
		seen[k] = true
	}
	for _, k := range o.Keywords {
		if !seen[k] {
			seen[k] = true
			s.Keywords = append(s.Keywords, k)
		}
	}
}

// Stats 汇总数量。
func (s Set) Stats() Stats {
	st := Stats{
		Hashes:   len(s.Hashes),
		IPs:      len(s.IPs),
		Domains:  len(s.Domains),
		Keywords: len(s.Keywords),
	}
	st.Total = st.Hashes + st.IPs + st.Domains + st.Keywords
	return st
}

var (
	reHex   = regexp.MustCompile(`^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$`)
	reIPv4  = regexp.MustCompile(`^(\d{1,3}\.){3}\d{1,3}$`)
	reSplit = regexp.MustCompile(`[,;]+`)
	reDom   = regexp.MustCompile(`^([a-zA-Z0-9_-]+\.)+[a-zA-Z]{2,}$`)
)

// Parse 解析自由文本（每行/逗号分隔，支持 # 行内注释），自动归类每个 token。
// 注意：故意不按空格切分，这样含空格的完整路径（如 C:\Program Files\x.exe）
// 会作为一个整体关键词，避免被切成 c:\program / files 这类泛化碎片导致误报。
func Parse(text string) Set {
	s := Set{
		Hashes:  map[string]struct{}{},
		IPs:     map[string]struct{}{},
		Domains: map[string]struct{}{},
	}
	seenKw := map[string]struct{}{}
	for _, rawLine := range strings.Split(text, "\n") {
		line := rawLine
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		for _, tok := range reSplit.Split(strings.TrimSpace(line), -1) {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			switch {
			case reHex.MatchString(tok):
				s.Hashes[strings.ToLower(tok)] = struct{}{}
			case reIPv4.MatchString(tok) || strings.Count(tok, ":") >= 2:
				s.IPs[tok] = struct{}{}
			case reDom.MatchString(tok):
				s.Domains[strings.ToLower(tok)] = struct{}{}
			default:
				kw := strings.ToLower(tok)
				if len([]rune(kw)) < 4 { // 跳过 n/ai/ioc 这类过短的泛化词，防误报
					continue
				}
				if _, ok := seenKw[kw]; !ok {
					seenKw[kw] = struct{}{}
					s.Keywords = append(s.Keywords, kw)
				}
			}
		}
	}
	return s
}

// Annotate marks matching rows and returns the number of hits.
func Annotate(res *model.ScanResult, s Set) int {
	if res == nil || s.Empty() {
		return 0
	}
	hits := 0

	mark := func(level *model.RiskLevel, score *int, reasons *[]string, reason string) {
		*level = model.RiskHigh
		*score += 100
		*reasons = append([]string{"⚠ 命中IOC：" + reason}, *reasons...)
		hits++
	}

	for i := range res.Processes {
		p := &res.Processes[i]
		if p.SHA256 != "" {
			if _, ok := s.Hashes[strings.ToLower(p.SHA256)]; ok {
				mark(&p.RiskLevel, &p.RiskScore, &p.RiskReasons, "哈希 "+shortHash(p.SHA256))
				continue
			}
		}
		if kw := matchText(s, p.Exe+" "+p.Cmdline); kw != "" {
			mark(&p.RiskLevel, &p.RiskScore, &p.RiskReasons, kw)
		}
	}

	for i := range res.Connections {
		c := &res.Connections[i]
		if _, ok := s.IPs[c.RemoteAddr]; ok && c.RemoteAddr != "" {
			mark(&c.RiskLevel, &c.RiskScore, &c.RiskReasons, "IP "+c.RemoteAddr)
			continue
		}
		if kw := matchText(s, c.RemoteAddr+" "+c.ProcessName); kw != "" {
			mark(&c.RiskLevel, &c.RiskScore, &c.RiskReasons, kw)
		}
	}

	for i := range res.Persistence {
		p := &res.Persistence[i]
		if kw := matchText(s, p.Command+" "+p.Location+" "+p.Name); kw != "" {
			mark(&p.RiskLevel, &p.RiskScore, &p.RiskReasons, kw)
		}
	}

	for i := range res.Accounts {
		a := &res.Accounts[i]
		if kw := matchText(s, a.Username+" "+a.HomeDir+" "+a.SSHKeyInfo); kw != "" {
			mark(&a.RiskLevel, &a.RiskScore, &a.RiskReasons, kw)
		}
	}

	for i := range res.EventLogs {
		e := &res.EventLogs[i]
		if e.SigmaRule != nil {
			continue
		}
		if h := matchHashInText(s, e.Detail); h != "" {
			mark(&e.RiskLevel, &e.RiskScore, &e.RiskReasons, "哈希 "+shortHash(h))
		} else if kw := matchText(s, e.Detail); kw != "" {
			mark(&e.RiskLevel, &e.RiskScore, &e.RiskReasons, kw)
		} else if matchHiddenCommand(s, e.HiddenCommandContains) {
			mark(&e.RiskLevel, &e.RiskScore, &e.RiskReasons, "已隐藏的命令内容")
		}
	}

	for i := range res.FileTimeline {
		f := &res.FileTimeline[i]
		if f.SHA256 != "" {
			if _, ok := s.Hashes[strings.ToLower(f.SHA256)]; ok {
				mark(&f.RiskLevel, &f.RiskScore, &f.RiskReasons, "哈希 "+shortHash(f.SHA256))
				continue
			}
		}
		if kw := matchText(s, f.Path+" "+f.Name); kw != "" {
			mark(&f.RiskLevel, &f.RiskScore, &f.RiskReasons, kw)
		}
	}

	for i := range res.WebLogs {
		w := &res.WebLogs[i]
		if _, ok := s.IPs[w.ClientIP]; ok && w.ClientIP != "" {
			mark(&w.RiskLevel, &w.RiskScore, &w.RiskReasons, "IP "+w.ClientIP)
			continue
		}
		if kw := matchText(s, w.ClientIP+" "+w.SamplePath+" "+w.UserAgent); kw != "" {
			mark(&w.RiskLevel, &w.RiskScore, &w.RiskReasons, kw)
		}
	}

	for i := range res.CmdHistory {
		c := &res.CmdHistory[i]
		if kw := matchText(s, c.Command); kw != "" {
			mark(&c.RiskLevel, &c.RiskScore, &c.RiskReasons, kw)
		} else if matchHiddenCommand(s, c.HiddenCommandContains) {
			mark(&c.RiskLevel, &c.RiskScore, &c.RiskReasons, "已隐藏的命令内容")
		}
	}

	return hits
}

func ipHit(s Set, ip string) bool {
	_, ok := s.IPs[ip]
	return ok
}

// ApplyWhitelist 把命中白名单基线的项降级为「正常」，用于压制已知良性导致的误报。
// 复用 IOC 的匹配方式（哈希精确、IP 精确、域名/关键词子串）。返回被降级的条目数。
func ApplyWhitelist(res *model.ScanResult, wl Set) int {
	if res == nil || wl.Empty() {
		return 0
	}
	n := 0
	clear := func(level *model.RiskLevel, score *int, reasons *[]string) {
		if *level == model.RiskInfo {
			return
		}
		*level = model.RiskInfo
		*score = 0
		*reasons = append([]string{"✓ 命中白名单基线，已降级为正常"}, *reasons...)
		n++
	}
	hashHit := func(h string) bool {
		if h == "" {
			return false
		}
		_, ok := wl.Hashes[strings.ToLower(h)]
		return ok
	}
	for i := range res.Processes {
		p := &res.Processes[i]
		if hashHit(p.SHA256) || matchText(wl, p.Exe+" "+p.Cmdline) != "" {
			clear(&p.RiskLevel, &p.RiskScore, &p.RiskReasons)
		}
	}
	for i := range res.Connections {
		c := &res.Connections[i]
		if (c.RemoteAddr != "" && ipHit(wl, c.RemoteAddr)) || matchText(wl, c.RemoteAddr+" "+c.ProcessName) != "" {
			clear(&c.RiskLevel, &c.RiskScore, &c.RiskReasons)
		}
	}
	for i := range res.Persistence {
		p := &res.Persistence[i]
		if matchText(wl, p.Command+" "+p.Location+" "+p.Name) != "" {
			clear(&p.RiskLevel, &p.RiskScore, &p.RiskReasons)
		}
	}
	for i := range res.Accounts {
		a := &res.Accounts[i]
		if matchText(wl, a.Username+" "+a.HomeDir) != "" {
			clear(&a.RiskLevel, &a.RiskScore, &a.RiskReasons)
		}
	}
	for i := range res.EventLogs {
		e := &res.EventLogs[i]
		if matchHiddenCommand(wl, e.HiddenCommandContains) {
			clear(&e.RiskLevel, &e.RiskScore, &e.RiskReasons)
		}
	}
	for i := range res.FileTimeline {
		f := &res.FileTimeline[i]
		if hashHit(f.SHA256) || matchText(wl, f.Path) != "" {
			clear(&f.RiskLevel, &f.RiskScore, &f.RiskReasons)
		}
	}
	for i := range res.WebLogs {
		w := &res.WebLogs[i]
		if (w.ClientIP != "" && ipHit(wl, w.ClientIP)) || matchText(wl, w.SamplePath) != "" {
			clear(&w.RiskLevel, &w.RiskScore, &w.RiskReasons)
		}
	}
	for i := range res.CmdHistory {
		c := &res.CmdHistory[i]
		if matchText(wl, c.Command) != "" || matchHiddenCommand(wl, c.HiddenCommandContains) {
			clear(&c.RiskLevel, &c.RiskScore, &c.RiskReasons)
		}
	}
	for i := range res.Integrity {
		it := &res.Integrity[i]
		if matchText(wl, it.Path) != "" {
			clear(&it.RiskLevel, &it.RiskScore, &it.RiskReasons)
		}
	}
	return n
}

// MatchText returns the first indicator found in text, if any.
func (s Set) MatchText(text string) string { return matchText(s, text) }

func matchHiddenCommand(s Set, contains func(string) bool) bool {
	for ip := range s.IPs {
		if contains(ip) {
			return true
		}
	}
	for domain := range s.Domains {
		if contains(domain) {
			return true
		}
	}
	for _, kw := range s.Keywords {
		if contains(kw) {
			return true
		}
	}
	return false
}

// matchText 在文本里匹配完整 IP 或域名 / 关键词子串，返回首个命中描述。
func matchText(s Set, text string) string {
	if text == "" {
		return ""
	}
	low := strings.ToLower(text)
	for ip := range s.IPs {
		if shared.ContainsIP(low, strings.ToLower(ip)) {
			return "IP " + ip
		}
	}
	for d := range s.Domains {
		if strings.Contains(low, d) {
			return "域名 " + d
		}
	}
	for _, kw := range s.Keywords {
		if strings.Contains(low, kw) {
			return "关键词 " + kw
		}
	}
	return ""
}

func matchHashInText(s Set, text string) string {
	if len(s.Hashes) == 0 || text == "" {
		return ""
	}
	low := strings.ToLower(text)
	for h := range s.Hashes {
		if strings.Contains(low, h) {
			return h
		}
	}
	return ""
}

func shortHash(h string) string {
	if len(h) <= 16 {
		return h
	}
	return h[:8] + "…" + h[len(h)-8:]
}
