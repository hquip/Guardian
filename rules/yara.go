package rules

import (
	"bytes"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
)

const YARAMemoryOverlap = 64

type YARA struct {
	Name, Source string
	Tags         []string
	Meta         map[string]string
	patterns     []yaraPattern
	condition    yaraPredicate
	memory       bool
}

type yaraPattern struct {
	name             string
	literal          []byte
	ascii, wide      bool
	nocase, fullword bool
	re               *regexp.Regexp
	memory           bool
	wideLiteral      []byte
	count            bool
}

type yaraState struct {
	data   []byte
	counts []int
}

type yaraPredicate func(yaraState) bool

func LoadYARA(path string) (out []*YARA, issues []Issue) {
	issues = Load(path, []string{".yar", ".yara"}, func(source string, data []byte) []Issue {
		r, skipped := ParseYARA(source, data)
		out = append(out, r...)
		return skipped
	})
	return
}

func ParseYARA(source string, data []byte) (out []*YARA, issues []Issue) {
	tokens, err := yaraLex(strings.TrimPrefix(string(data), "\uFEFF"))
	if err != nil {
		return nil, []Issue{{Source: source, Reason: err.Error()}}
	}
	var blocked bool
	for len(tokens) != 0 {
		if tokens[0] == "import" || tokens[0] == "include" {
			if len(tokens) < 2 || !strings.HasPrefix(tokens[1], "\"") {
				issues = append(issues, Issue{Source: source, Reason: "invalid import/include directive"})
				break
			}
			if tokens[0] == "include" {
				issues = append(issues, Issue{Source: source, Reason: "include is unsupported; included rules are not loaded"})
				blocked = true
			}
			tokens = tokens[2:]
			continue
		}
		global, private := false, false
		for len(tokens) > 0 && (tokens[0] == "global" || tokens[0] == "private") {
			global = global || tokens[0] == "global"
			private = private || tokens[0] == "private"
			tokens = tokens[1:]
		}
		if len(tokens) < 3 || tokens[0] != "rule" || !yaraIdent(tokens[1]) {
			issues = append(issues, Issue{Source: source, Reason: "expected a named YARA rule"})
			break
		}
		r := &YARA{Name: tokens[1], Source: source}
		p := yaraParser{tokens: tokens[2:]}
		if p.take(":") {
			for yaraIdent(p.peek()) {
				r.Tags = append(r.Tags, p.next())
			}
		}
		if !p.take("{") {
			issues = append(issues, Issue{source, r.Name, "expected rule body"})
			break
		}
		depth, end := 1, 0
		for end < len(p.tokens) && depth > 0 {
			switch p.tokens[end] {
			case "{":
				depth++
			case "}":
				depth--
			}
			end++
		}
		if depth != 0 {
			issues = append(issues, Issue{source, r.Name, "unterminated rule"})
			break
		}
		tokens = p.tokens[end:]
		switch {
		case global:
			blocked = true
			err = fmt.Errorf("global rules are unsupported")
		case private:
			err = fmt.Errorf("private rules are unsupported")
		default:
			err = r.parse(p.tokens[:end-1])
		}
		if err != nil {
			issues = append(issues, Issue{source, r.Name, err.Error()})
		} else {
			out = append(out, r)
		}
	}
	if blocked {
		for _, r := range out {
			issues = append(issues, Issue{source, r.Name, "file uses unsupported global/include semantics"})
		}
		out = nil
	}
	if len(out)+len(issues) == 0 {
		issues = append(issues, Issue{Source: source, Reason: "no YARA rules found"})
	}
	return
}

func yaraLex(src string) (tokens []string, err error) {
	for i := 0; i < len(src); {
		start := i
		switch {
		case strings.ContainsRune(" \t\r\n", rune(src[i])):
			i++
			continue
		case strings.HasPrefix(src[i:], "//"):
			if n := strings.IndexByte(src[i:], '\n'); n >= 0 {
				i += n
				continue
			}
			return tokens, nil
		case strings.HasPrefix(src[i:], "/*"):
			n := strings.Index(src[i+2:], "*/")
			if n < 0 {
				return nil, fmt.Errorf("unterminated comment at byte %d", i)
			}
			i += n + 4
			continue
		case src[i] == '"' || src[i] == '/' && len(tokens) > 0 && (tokens[len(tokens)-1] == "=" || tokens[len(tokens)-1] == "matches"):
			delim := src[i]
			i++
			for i < len(src) && src[i] != delim && src[i] != '\n' {
				if src[i] == '\\' && i+1 < len(src) {
					i++
				}
				i++
			}
			if i == len(src) || src[i] != delim {
				return nil, fmt.Errorf("unterminated literal at byte %d", start)
			}
			i++
		case yaraWord(src[i]) || src[i] == '$' || src[i] == '#':
			i++
			for i < len(src) && yaraWord(src[i]) {
				i++
			}
			if src[start] == '$' && i < len(src) && src[i] == '*' {
				i++
			}
		case i+1 < len(src) && (strings.ContainsRune("=!<>", rune(src[i])) && src[i+1] == '='):
			i += 2
		default:
			i++
		}
		tokens = append(tokens, src[start:i])
	}
	return tokens, nil
}

func yaraWord(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func yaraIdent(s string) bool {
	if s == "" || s[0] >= '0' && s[0] <= '9' {
		return false
	}
	for i := range len(s) {
		if !yaraWord(s[i]) {
			return false
		}
	}
	return true
}

type yaraParser struct {
	tokens []string
}

func (p *yaraParser) peek() string {
	if len(p.tokens) == 0 {
		return ""
	}
	return p.tokens[0]
}

func (p *yaraParser) next() string {
	t := p.peek()
	if t != "" {
		p.tokens = p.tokens[1:]
	}
	return t
}

func (p *yaraParser) take(want string) bool {
	if p.peek() != want {
		return false
	}
	p.next()
	return true
}

func (p *yaraParser) section(name string) bool {
	return len(p.tokens) >= 2 && p.tokens[0] == name && p.tokens[1] == ":"
}

func (r *YARA) parse(tokens []string) error {
	p := yaraParser{tokens}
	if p.section("meta") {
		p.tokens = p.tokens[2:]
		r.Meta = map[string]string{}
		for p.peek() != "" && !p.section("strings") && !p.section("condition") {
			key := p.next()
			if !yaraIdent(key) || !p.take("=") {
				return fmt.Errorf("invalid meta declaration %q", key)
			}
			val := p.next()
			if strings.HasPrefix(val, "\"") {
				text, err := strconv.Unquote(val)
				if err != nil {
					return fmt.Errorf("invalid meta string: %w", err)
				}
				val = text
			} else if val != "true" && val != "false" {
				if val == "-" {
					val += p.next()
				}
				if _, err := yaraInteger(val); err != nil {
					return fmt.Errorf("invalid meta value %q", val)
				}
			}
			r.Meta[key] = val
		}
	}
	if p.section("strings") {
		p.tokens = p.tokens[2:]
		seen := map[string]bool{}
		for p.peek() != "" && !p.section("condition") {
			pat, err := p.pattern()
			if err != nil {
				return err
			}
			if pat.name != "$" && seen[pat.name] {
				return fmt.Errorf("duplicate string %s", pat.name)
			}
			seen[pat.name] = true
			r.patterns = append(r.patterns, pat)
		}
	}
	if !p.section("condition") {
		return fmt.Errorf("missing condition section")
	}
	p.tokens = p.tokens[2:]
	if len(p.tokens) > 512 {
		return fmt.Errorf("condition exceeds 512 tokens")
	}
	c := yaraCondition{yaraParser: p, patterns: r.patterns, memory: true}
	pred, err := c.expr(0)
	if err != nil {
		return err
	}
	if c.peek() != "" {
		return fmt.Errorf("unsupported condition near %q", c.peek())
	}
	r.condition, r.memory = pred, c.memory
	return nil
}

func (p *yaraParser) pattern() (s yaraPattern, err error) {
	s.name = p.next()
	if !strings.HasPrefix(s.name, "$") || (s.name != "$" && !yaraIdent(s.name[1:])) || !p.take("=") {
		return s, fmt.Errorf("invalid string declaration %q", s.name)
	}
	body := p.next()
	isHex := body == "{"
	s.memory = true
	switch {
	case strings.HasPrefix(body, "\""):
		val, err := strconv.Unquote(body)
		if err != nil || val == "" {
			return s, fmt.Errorf("%s: unsupported or empty text string", s.name)
		}
		s.literal = []byte(val)
	case strings.HasPrefix(body, "/"):
		body = strings.ReplaceAll(body[1:len(body)-1], "\\/", "/")
		flags := ""
		if p.peek() == "i" || p.peek() == "s" || p.peek() == "is" || p.peek() == "si" {
			flags = p.next()
		}
		if flags != "" {
			body = "(?" + flags + ")" + body
		}
		s.memory = !strings.ContainsAny(body, "^$") && !strings.Contains(body, "\\b") && !strings.Contains(body, "\\B")
	case body == "{":
		var tokens []string
		for p.peek() != "" && p.peek() != "}" {
			tokens = append(tokens, p.next())
		}
		if !p.take("}") || len(tokens) > 2048 {
			return s, fmt.Errorf("%s: invalid or oversized hex pattern", s.name)
		}
		h := yaraParser{tokens}
		body, err = h.hex(false)
		if err != nil || h.peek() != "" {
			return s, fmt.Errorf("%s: unsupported hex pattern: %v", s.name, err)
		}
	default:
		return s, fmt.Errorf("%s: expected text, hex or regex", s.name)
	}
	for p.peek() != "" && !strings.HasPrefix(p.peek(), "$") && !p.section("condition") {
		mod := p.next()
		switch mod {
		case "ascii":
			s.ascii = true
		case "wide":
			s.wide = true
		case "nocase":
			s.nocase = true
		case "fullword":
			s.fullword = true
			s.memory = false
		default:
			return s, fmt.Errorf("%s: unsupported string modifier %q", s.name, mod)
		}
	}
	if s.literal == nil {
		if s.wide || s.fullword || isHex && (s.ascii || s.nocase) {
			return s, fmt.Errorf("%s: unsupported regex/hex modifiers", s.name)
		}
		if s.nocase {
			body = "(?i)" + body
		}
		s.re, err = regexp.Compile(body)
		if err != nil || s.re.MatchString("") {
			return s, fmt.Errorf("%s: unsupported or empty-matching regex: %v", s.name, err)
		}
		if s.memory {
			expr, err := syntax.Parse(body, syntax.Perl)
			s.memory = err == nil && yaraRegexWidth(expr) <= YARAMemoryOverlap+1
		}
	} else {
		s.ascii = s.ascii || !s.wide
		if s.nocase {
			for i, b := range s.literal {
				s.literal[i] = yaraFold(b)
			}
		}
		if s.wide {
			s.wideLiteral = make([]byte, 2*len(s.literal))
			for i, b := range s.literal {
				s.wideLiteral[2*i] = b
			}
		}
		s.memory = s.memory && max(len(s.literal), len(s.wideLiteral)) <= YARAMemoryOverlap+1
	}
	return s, nil
}

func yaraRegexWidth(expr *syntax.Regexp) int {
	const tooWide = YARAMemoryOverlap + 2
	switch expr.Op {
	case syntax.OpLiteral:
		return min(len(expr.Rune), tooWide)
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return 1
	case syntax.OpEmptyMatch, syntax.OpNoMatch:
		return 0
	case syntax.OpCapture, syntax.OpQuest:
		return yaraRegexWidth(expr.Sub[0])
	case syntax.OpRepeat:
		if expr.Max >= 0 {
			return min(expr.Max*yaraRegexWidth(expr.Sub[0]), tooWide)
		}
	case syntax.OpConcat, syntax.OpAlternate:
		width := 0
		for _, sub := range expr.Sub {
			n := yaraRegexWidth(sub)
			if expr.Op == syntax.OpConcat {
				width = min(width+n, tooWide)
			} else {
				width = max(width, n)
			}
		}
		return width
	}
	return tooWide
}

func (p *yaraParser) hex(group bool) (string, error) {
	var out strings.Builder
	branch := false
	for p.peek() != "" {
		t := p.next()
		switch t {
		case "(":
			body, err := p.hex(true)
			if err != nil {
				return "", err
			}
			out.WriteString("(?:" + body + ")")
		case "|":
			if !group || !branch {
				return "", fmt.Errorf("invalid hex alternative")
			}
			out.WriteByte('|')
			branch = false
			continue
		case ")":
			if group && branch {
				return out.String(), nil
			}
			return "", fmt.Errorf("invalid hex group")
		case "[":
			min := p.next()
			max := min
			if p.take("-") {
				if min == "-" {
					min = "0"
				}
				if p.peek() != "]" {
					max = p.next()
				} else {
					max = ""
				}
			} else if min == "-" {
				min, max = "0", ""
			}
			a, errA := strconv.Atoi(min)
			b, errB := strconv.Atoi(max)
			if !p.take("]") || errA != nil || a < 0 || a > 1000 || (max != "" && (errB != nil || b < a || b > 1000)) || !branch || p.peek() == "" || p.peek() == ")" || p.peek() == "|" {
				return "", fmt.Errorf("invalid or unsupported hex jump")
			}
			out.WriteString("(?s:.){" + min + "," + max + "}")
		default:
			for len(t) < 2 && p.peek() != "" {
				t += p.next()
			}
			if len(t)%2 != 0 {
				return "", fmt.Errorf("invalid hex byte %q", t)
			}
			for len(t) > 0 {
				a, b := hexNibble(t[0]), hexNibble(t[1])
				if a < -1 || b < -1 {
					return "", fmt.Errorf("invalid hex byte %q", t[:2])
				}
				switch {
				case a == -1 && b == -1:
					out.WriteString("(?s:.)")
				case a == -1:
					out.WriteByte('[')
					for i := 0; i < 16; i++ {
						fmt.Fprintf(&out, "\\x%02x", i*16+b)
					}
					out.WriteByte(']')
				case b == -1:
					fmt.Fprintf(&out, "[\\x%02x-\\x%02x]", a*16, a*16+15)
				default:
					fmt.Fprintf(&out, "\\x%02x", a*16+b)
				}
				t = t[2:]
			}
		}
		branch = true
	}
	if group || !branch {
		return "", fmt.Errorf("empty or unterminated hex expression")
	}
	return out.String(), nil
}

func hexNibble(c byte) int {
	switch {
	case c == '?':
		return -1
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -2
}

func (r *YARA) Match(data []byte) (bool, []string) {
	counts := make([]int, len(r.patterns))
	r.scan(data, counts, false)
	return r.result(data, counts)
}

func (r *YARA) MemorySupported() bool { return r.memory }

type YARAMemory struct {
	rule   *YARA
	counts []int
	seen   bool
}

func (r *YARA) NewMemory() *YARAMemory {
	return &YARAMemory{rule: r, counts: make([]int, len(r.patterns))}
}

func (m *YARAMemory) Feed(data []byte) {
	if m.rule.memory && len(data) > 0 {
		m.seen = true
		m.rule.scan(data, m.counts, true)
	}
}

func (m *YARAMemory) Result() (bool, []string) {
	if !m.seen {
		return false, nil
	}
	return m.rule.result(nil, m.counts)
}

func (r *YARA) result(data []byte, counts []int) (bool, []string) {
	if !r.condition(yaraState{data: data, counts: counts}) {
		return false, nil
	}
	var hit []string
	for i, n := range counts {
		if n > 0 {
			hit = append(hit, r.patterns[i].name)
		}
	}
	return true, hit
}

func (r *YARA) scan(data []byte, counts []int, memory bool) {
	var latin, folded []byte
	for i, s := range r.patterns {
		if memory && counts[i] > 0 {
			continue
		}
		if s.re != nil {
			if latin == nil {
				latin = data
				for j, b := range data {
					if b >= 128 {
						latin = make([]byte, 0, len(data)+len(data)/4)
						latin = append(latin, data[:j]...)
						for _, b := range data[j:] {
							latin = append(latin, string(rune(b))...)
						}
						break
					}
				}
			}
			if s.re.Match(latin) {
				counts[i] = 1
			}
			continue
		}
		input := data
		if s.nocase {
			if folded == nil {
				folded = make([]byte, len(data))
				for i, b := range data {
					folded[i] = yaraFold(b)
				}
			}
			input = folded
		}
		if s.ascii {
			counts[i] += s.countText(input, s.literal, false, !s.count)
		}
		if s.wide && (s.count || counts[i] == 0) {
			counts[i] += s.countText(input, s.wideLiteral, true, !s.count)
		}
	}
}

func yaraFold(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func (s yaraPattern) textAt(data []byte, offset int) bool {
	matches := func(lit []byte, wide bool) bool {
		if len(lit) > len(data)-offset {
			return false
		}
		for i, want := range lit {
			got := data[offset+i]
			if s.nocase {
				got = yaraFold(got)
			}
			if got != want {
				return false
			}
		}
		return !s.fullword || yaraBoundary(data, offset, offset+len(lit), wide)
	}
	return s.ascii && matches(s.literal, false) || s.wide && matches(s.wideLiteral, true)
}

func (s yaraPattern) countText(data, lit []byte, wide, first bool) int {
	n := 0
	for pos := 0; pos < len(data); {
		start := bytes.Index(data[pos:], lit)
		if start < 0 {
			break
		}
		start += pos
		if !s.fullword || yaraBoundary(data, start, start+len(lit), wide) {
			n++
			if first {
				return n
			}
		}
		pos = start + 1
	}
	return n
}

func yaraBoundary(data []byte, start, end int, wide bool) bool {
	word := func(b byte) bool { return b != '_' && yaraWord(b) }
	if wide {
		return !(start >= 2 && data[start-1] == 0 && word(data[start-2])) &&
			!(end+1 < len(data) && word(data[end]) && data[end+1] == 0)
	}
	return !(start > 0 && word(data[start-1])) && !(end < len(data) && word(data[end]))
}
