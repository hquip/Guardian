package offline

import (
	"bufio"
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf16"

	"guardian/collector/memshell"
	"guardian/collector/shared"
	ioc "guardian/ioc/indicators"
	"guardian/model"
)

// MemDumpResult contains recoverable findings even when coverage is incomplete.
type MemDumpResult struct {
	Format       string                `json:"format"`
	Architecture string                `json:"architecture,omitempty"`
	ProcessName  string                `json:"processName,omitempty"`
	Modules      []MemoryModule        `json:"modules"`
	Anomalies    []model.MemoryAnomaly `json:"anomalies"`
	RuleHits     []model.RuleHit       `json:"ruleHits"`
	Findings     []model.Finding       `json:"findings"`
}

// AnalyzeMemoryDump reads a Windows minidump, ELF core, or raw memory image.
func AnalyzeMemoryDump(path string, iocDB *ioc.DB) (out MemDumpResult, sources []model.SourceStatus) {
	record := func(count int, err error) {
		s := model.SourceStatus{Source: path, Dimension: model.DimMemShell, Part: "离线内存", Count: count, Status: diskSourceState(err, count)}
		if err != nil {
			s.Detail = err.Error()
		}
		sources = append(sources, s)
	}
	info, err := os.Stat(path)
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("not a regular memory dump")
	}
	if err != nil {
		record(0, err)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		record(0, err)
		return
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		record(0, err)
		return
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		record(0, errors.New("not a nonempty regular memory dump"))
		return
	}
	r := dumpReader{f, uint64(info.Size())}
	magic, err := r.read(0, min(r.size, 4))
	if err != nil {
		record(0, err)
		return
	}
	var d dumpLayout
	switch {
	case string(magic) == "MDMP":
		out.Format = "minidump"
		d, err = parseMinidump(r)
	case string(magic) == elf.ELFMAG:
		out.Format = "elf-core"
		d, err = parseELFCore(r)
	case len(magic) < 4 && (strings.HasPrefix("MDMP", string(magic)) || strings.HasPrefix(elf.ELFMAG, string(magic))):
		err = errors.New("truncated memory dump signature")
	default:
		out.Format = "raw"
		d.ranges = []memoryRange{{size: r.size}}
	}
	out.Architecture, out.ProcessName, out.Modules = d.architecture, d.process, d.modules
	if len(d.ranges) == 0 && err == nil {
		err = errors.New("dump contains no readable memory streams")
	}
	inspectDumpModules(&out)
	scanner := newDumpScanner(path, iocDB, &out)
	count, scanErr := scanner.scan(r, mergeDumpRanges(d.ranges))
	scanner.finish()
	record(count+len(d.modules), errors.Join(err, scanErr))
	return
}

func inspectDumpModules(out *MemDumpResult) {
	seen := make(map[string]bool)
	for _, m := range out.Modules {
		p := strings.ToLower(strings.ReplaceAll(m.Path, "\\", "/"))
		if seen[p] {
			continue
		}
		seen[p] = true
		switch out.Format {
		case "minidump":
			if strings.Contains(p, "/temp/") || strings.Contains(p, "/users/public/") {
				out.addAnomaly("writable-module-path", m.Path, m.Address, 65, "已加载模块位于临时目录或公共可写目录")
			}
		case "elf-core":
			switch {
			case strings.HasSuffix(p, " (deleted)"):
				out.addAnomaly("deleted-mapping", m.Path, m.Address, 65, "内存映射的文件已被删除")
			case strings.HasPrefix(p, "/tmp/"), strings.HasPrefix(p, "/dev/shm/"):
				out.addAnomaly("writable-file-mapping", m.Path, m.Address, 45, "内存映射来自临时目录或共享内存")
			}
		}
	}
}

func (out *MemDumpResult) addAnomaly(kind, path string, address uint64, score int, reason string) {
	out.Anomalies = append(out.Anomalies, model.MemoryAnomaly{
		Kind: kind, Path: path, Address: address, RiskLevel: shared.LevelFromScore(score),
		RiskScore: score, RiskReasons: []string{reason},
	})
}

const dumpChunkSize = 4 << 20

type dumpPattern struct {
	label       string
	plain, wide []byte
	re          *regexp.Regexp
	fold, token bool
}

func textDumpPattern(s string, token bool) dumpPattern {
	s = strings.ToLower(s)
	p := dumpPattern{label: s, plain: []byte(s), fold: true, token: token}
	for _, w := range utf16.Encode([]rune(s)) {
		p.wide = binary.LittleEndian.AppendUint16(p.wide, w)
	}
	return p
}

// Network IOCs match whole tokens, not prefixes of other IPs or hostnames.
func dumpTokenByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '.' || b == '_' || b == '-' || b == '%'
}

func (p dumpPattern) index(buf []byte, first, last bool) int {
	if len(p.plain) == 0 {
		return -1
	}
	find := func(needle []byte, stride int) int {
		for off := 0; off < len(buf); {
			at := bytes.Index(buf[off:], needle)
			if at == -1 {
				break
			}
			at += off
			end := at + len(needle)
			isToken := func(b byte) bool { return dumpTokenByte(b) || b == ':' && strings.Contains(p.label, ":") }
			left := at >= stride && (stride == 1 || buf[at-1] == 0) && isToken(buf[at-stride])
			right := len(buf)-end >= stride && (stride == 1 || buf[end+1] == 0) && isToken(buf[end])
			if !p.token || !left && !right && (at >= stride || first) && (len(buf)-end >= stride || last) {
				return at
			}
			off = at + 1
		}
		return -1
	}
	at := find(p.plain, 1)
	if at == -1 && len(p.wide) != 0 {
		at = find(p.wide, 2)
	}
	return at
}

type dumpRule struct {
	rule     memshell.ScanRule
	patterns []dumpPattern
	hits     []string
}

type dumpScanner struct {
	path    string
	out     *MemDumpResult
	rules   []dumpRule
	iocs    []dumpPattern
	seen    map[string]bool
	mapped  []dumpInterval
	runtime []dumpInterval
	generic []dumpRule
	overlap int
}

type dumpInterval struct{ start, maxEnd uint64 }

func newDumpScanner(path string, db *ioc.DB, out *MemDumpResult) *dumpScanner {
	s := &dumpScanner{path: path, out: out, seen: map[string]bool{}, overlap: 64 << 10}
	for _, m := range out.Modules {
		s.mapped = append(s.mapped, dumpInterval{m.Address, m.Address + m.Size})
		if out.Format == "minidump" && windowsRuntimeModule(m.Path) {
			s.runtime = append(s.runtime, dumpInterval{m.Address, m.Address + m.Size})
		}
	}
	sort.Slice(s.runtime, func(i, j int) bool { return s.runtime[i].start < s.runtime[j].start })
	sort.Slice(s.mapped, func(i, j int) bool { return s.mapped[i].start < s.mapped[j].start })
	for i := 1; i < len(s.mapped); i++ {
		s.mapped[i].maxEnd = max(s.mapped[i].maxEnd, s.mapped[i-1].maxEnd)
	}
	for _, r := range memshell.AllRules() {
		st := dumpRule{rule: r}
		for _, x := range r.Strings {
			if x != "" {
				st.patterns = append(st.patterns, textDumpPattern(x, false))
			}
		}
		for _, x := range r.Hexes {
			st.patterns = append(st.patterns, dumpPattern{label: "hex:" + hex.EncodeToString(x), plain: x})
		}
		for _, x := range r.Regexps {
			st.patterns = append(st.patterns, dumpPattern{label: "re:" + x.String(), re: x})
		}
		for _, p := range st.patterns {
			s.overlap = max(s.overlap, len(p.plain)+4, len(p.wide)+4)
		}
		if r.Threshold > 0 && r.Threshold <= len(st.patterns) {
			if out.Format == "minidump" && (r.Name == "Generic_Webshell" || r.Name == "PowerShell_Obfuscation") &&
				len(r.Hexes) == 0 && len(r.Regexps) == 0 {
				s.generic = append(s.generic, st)
			} else {
				s.rules = append(s.rules, st)
			}
		}
	}
	s.iocs = dumpIOCPatterns(db)
	for _, p := range s.iocs {
		s.overlap = max(s.overlap, len(p.wide)+4)
	}
	return s
}

func windowsRuntimeModule(name string) bool {
	p := strings.ToLower(strings.ReplaceAll(name, "\\", "/"))
	if len(p) < 3 || p[0] < 'a' || p[0] > 'z' || p[1:3] != ":/" {
		return false
	}
	p = path.Clean(p[2:])
	if strings.HasSuffix(p, ".dll") && windowsFrameworkAssemblyPath(p) {
		return true
	}
	switch path.Base(p) {
	case "mscorlib.dll", "mscorlib.ni.dll", "clr.dll", "coreclr.dll", "mscorwks.dll", "mscoree.dll", "clrjit.dll", "system.private.corelib.dll":
		return strings.HasPrefix(p, "/windows/system32/") ||
			strings.HasPrefix(p, "/windows/syswow64/") ||
			strings.HasPrefix(p, "/windows/microsoft.net/") ||
			strings.HasPrefix(p, "/windows/assembly/") ||
			strings.HasPrefix(p, "/program files/dotnet/") ||
			strings.HasPrefix(p, "/program files (x86)/dotnet/")
	}
	return false
}

func windowsFrameworkAssemblyPath(p string) bool {
	if strings.HasPrefix(p, "/windows/microsoft.net/framework/") ||
		strings.HasPrefix(p, "/windows/microsoft.net/framework64/") {
		return true
	}
	for _, root := range []string{"/windows/microsoft.net/assembly/", "/windows/assembly/"} {
		if relative, ok := strings.CutPrefix(p, root); ok {
			cache, _, _ := strings.Cut(relative, "/")
			switch cache {
			case "gac", "gac_32", "gac_64", "gac_msil":
				return true
			}
		}
	}
	return false
}

func dumpIOCPatterns(db *ioc.DB) []dumpPattern {
	if db == nil {
		return nil
	}
	var out []dumpPattern
	add := func(x string, token bool) {
		if x != "" {
			out = append(out, textDumpPattern(x, token))
		}
	}
	for _, x := range db.Keywords {
		add(x, false)
	}
	for x := range db.IPs {
		add(x, true)
	}
	for x := range db.Domains {
		add(x, true)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].label < out[j].label })
	return out
}

var dumpCommands = []struct {
	kind, reason string
	re           *regexp.Regexp
}{
	{"reverse-shell-command", "内存中存在交互式 shell 与网络重定向命令特征", regexp.MustCompile(`(?i)\b(?:ba)?sh[ \t]+-i[^\r\n\x00]{0,100}(?:/dev/tcp/|>&[ \t]*[/0-9])`)},
	{"credential-dump-command", "内存中存在凭据转储命令特征", regexp.MustCompile(`(?i)\bsekurlsa::(?:logonpasswords|minidump)\b`)},
}

func (s *dumpScanner) scan(r dumpReader, ranges []memoryRange) (int, error) {
	if len(ranges) == 0 {
		return 0, nil
	}
	buf := make([]byte, dumpChunkSize+s.overlap)
	var problems dumpProblems
	count := 0
	for _, region := range ranges {
		n, err := scanDumpRange(r, region, buf, s.overlap, s.feed)
		problems.add(err)
		if n > 0 {
			count++
			s.regexRules(r, region)
			region.size = n
			problems.add(s.scanGeneric(r, region, buf))
		}
	}
	return count, problems.err()
}

func scanDumpRange(r dumpReader, region memoryRange, buf []byte, overlap int, feed func([]byte, uint64, bool, bool)) (uint64, error) {
	carry := 0
	var done uint64
	for done < region.size {
		want := int(min(dumpChunkSize, region.size-done))
		n, err := r.ReadAt(buf[carry:carry+want], int64(region.offset+done))
		if n > 0 {
			b := buf[:carry+n]
			feed(b, region.address+done-uint64(carry), done == uint64(carry), done+uint64(n) == region.size)
			carry = min(overlap, len(b))
			copy(buf[:carry], b[len(b)-carry:])
			done += uint64(n)
		}
		if n != want {
			if err == nil || err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return done, fmt.Errorf("read dump memory at %#x: %w", region.address+done, err)
		}
	}
	return done, nil
}

func (s *dumpScanner) scanGeneric(r dumpReader, region memoryRange, buf []byte) error {
	if len(s.generic) == 0 {
		return nil
	}
	var problems dumpProblems
	scanSpan := func(start, end uint64) {
		if start >= end {
			return
		}
		hits := make([]map[int]bool, len(s.generic))
		for i := range s.generic {
			hits[i] = make(map[int]bool)
		}
		span := memoryRange{region.offset + start - region.address, start, end - start}
		_, err := scanDumpRange(r, span, buf, s.overlap, func(b []byte, _ uint64, first, last bool) {
			low := lowerDumpBytes(b)
			for i := range s.generic {
				g := &s.generic[i]
				if len(g.hits) >= g.rule.Threshold {
					continue
				}
				for j, p := range g.patterns {
					if !hits[i][j] && p.index(low, first, last) >= 0 {
						hits[i][j] = true
					}
				}
				if len(hits[i]) >= g.rule.Threshold {
					for j := range hits[i] {
						g.hits = append(g.hits, g.patterns[j].label)
					}
				}
			}
		})
		problems.add(err)
	}
	start, end := region.address, region.address+region.size
	for _, m := range s.runtime {
		if m.maxEnd <= start {
			continue
		}
		if m.start >= end {
			break
		}
		scanSpan(start, m.start)
		start = max(start, m.maxEnd)
	}
	scanSpan(start, end)
	return problems.err()
}

func (s *dumpScanner) feed(buf []byte, addr uint64, first, last bool) {
	low := lowerDumpBytes(buf)
	for i := range s.rules {
		r := &s.rules[i]
		for j := range r.patterns {
			p := &r.patterns[j]
			b := buf
			if p.fold {
				b = low
			}
			if p.index(b, first, last) >= 0 {
				r.hits = append(r.hits, p.label)
				p.plain, p.wide = nil, nil
			}
		}
	}
	for _, p := range s.iocs {
		key := "IOC:" + p.label
		if !s.seen[key] {
			if at := p.index(low, first, last); at >= 0 {
				s.seen[key] = true
				s.out.addAnomaly("ioc", "", addr+uint64(at), 90, key)
			}
		}
	}
	for _, c := range dumpCommands {
		if !s.seen[c.kind] {
			if loc := c.re.FindIndex(buf); loc != nil {
				s.seen[c.kind] = true
				s.out.addAnomaly(c.kind, "", addr+uint64(loc[0]), 70, c.reason)
			}
		}
	}
	s.inspectHeaders(buf, addr)
}

func lowerDumpBytes(buf []byte) []byte {
	low := make([]byte, len(buf))
	for i, v := range buf {
		if v >= 'A' && v <= 'Z' {
			v += 'a' - 'A'
		}
		low[i] = v
	}
	return low
}

// RE2's reader matcher can span the whole contiguous range, including patterns
// whose maximum length is unbounded. Never join disjoint virtual areas.
func (s *dumpScanner) regexRules(r dumpReader, region memoryRange) {
	for i := range s.rules {
		st := &s.rules[i]
		for j := range st.patterns {
			p := &st.patterns[j]
			if p.re != nil && p.re.MatchReader(bufio.NewReaderSize(io.NewSectionReader(r, int64(region.offset), int64(region.size)), 64<<10)) {
				st.hits = append(st.hits, p.label)
				p.re = nil
			}
		}
	}
}

func (s *dumpScanner) inspectHeaders(b []byte, addr uint64) {
	const page = 4096
	for i := int((-addr) & (page - 1)); i+64 <= len(b); i += page {
		at := addr + uint64(i)
		kind := dumpExecutableHeader(b[i:])
		if kind == "" || s.seen[kind] {
			continue
		}
		index := sort.Search(len(s.mapped), func(i int) bool { return s.mapped[i].start > at })
		if index != 0 && at < s.mapped[index-1].maxEnd {
			continue
		}
		s.seen[kind] = true
		s.out.addAnomaly("unbacked-"+kind, "", at, 45, "非已知文件映射内存中存在 "+kind+" 可执行文件头；需核实是否为反射加载或普通文件缓存")
	}
}

func dumpExecutableHeader(b []byte) string {
	switch {
	case string(b[:2]) == "MZ":
		off := uint64(u32(b[0x3c:]))
		if off < 64 || off > 65536-26 || off+26 > uint64(len(b)) {
			return ""
		}
		p := b[off:]
		if string(p[:4]) == "PE\x00\x00" && u16(p[4:]) != 0 && u16(p[6:]) > 0 &&
			u16(p[22:])&2 != 0 && (u16(p[24:]) == 0x10b || u16(p[24:]) == 0x20b) {
			return "PE"
		}
	case string(b[:4]) == elf.ELFMAG:
		var order binary.ByteOrder
		switch b[5] {
		case 1:
			order = binary.LittleEndian
		case 2:
			order = binary.BigEndian
		default:
			return ""
		}
		t := elf.Type(order.Uint16(b[16:]))
		if (t == elf.ET_DYN || t == elf.ET_EXEC) && b[6] == 1 &&
			(b[4] == 1 && order.Uint16(b[40:]) == 52 && order.Uint16(b[44:]) > 0 ||
				b[4] == 2 && order.Uint16(b[52:]) == 64 && order.Uint16(b[56:]) > 0) {
			return "ELF"
		}
	}
	return ""
}

func (s *dumpScanner) finish() {
	for _, r := range append(s.rules, s.generic...) {
		if len(r.hits) < r.rule.Threshold {
			continue
		}
		sort.Strings(r.hits)
		matched := strings.Join(r.hits, ", ")
		score := 75
		switch strings.ToLower(r.rule.Family) {
		case "webshell", "obfuscation", "download-exec", "reverseshell":
			score = 35
		}
		s.out.RuleHits = append(s.out.RuleHits, model.RuleHit{
			Rule: r.rule.Name, Family: r.rule.Family, Path: s.path, Matched: matched,
			RiskLevel: shared.LevelFromScore(score), RiskScore: score,
			RiskReasons: []string{"内存命中规则 [" + r.rule.Name + "]：" + matched},
		})
	}
	add := func(category, title string, level model.RiskLevel, score int, reasons []string) {
		if level == model.RiskHigh {
			s.out.Findings = append(s.out.Findings, model.Finding{
				Category: category, Title: title, Source: s.path,
				RiskLevel: level, RiskScore: score, RiskReasons: reasons,
			})
		}
	}
	for _, a := range s.out.Anomalies {
		add(model.DimMemShell, a.Kind, a.RiskLevel, a.RiskScore, a.RiskReasons)
	}
	for _, r := range s.out.RuleHits {
		add(model.DimRules, r.Rule, r.RiskLevel, r.RiskScore, r.RiskReasons)
	}
	sort.SliceStable(s.out.Findings, func(i, j int) bool {
		return s.out.Findings[i].RiskScore > s.out.Findings[j].RiskScore
	})
}
