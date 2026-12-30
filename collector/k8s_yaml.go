package collector

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const kubeYAMLDepth = 48

type kubeYAMLLine struct {
	indent, number int
	text           string
}

func parseKubeYAML(data []byte) ([]any, error) {
	var docs []any
	var lines []kubeYAMLLine
	flush := func() error {
		if len(lines) == 0 {
			return nil
		}
		p := kubeYAMLParser{lines: lines}
		value, err := p.block(lines[0].indent, 0)
		if err != nil {
			return err
		}
		if p.pos != len(lines) {
			return p.error("缩进或文档结构无效")
		}
		if value != nil {
			docs = append(docs, value)
		}
		lines = nil
		return nil
	}
	raw := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for i, line := range raw {
		left := strings.TrimLeft(line, " ")
		indent := len(line) - len(left)
		if strings.HasPrefix(left, "\t") {
			return docs, fmt.Errorf("YAML 第 %d 行含有不支持的制表符缩进", i+1)
		}
		t := strings.TrimSpace(kubeYAMLComment(left))
		if indent == 0 && (t == "---" || t == "...") {
			if err := flush(); err != nil {
				return docs, err
			}
			continue
		}
		if t == "" || indent == 0 && strings.HasPrefix(t, "%YAML ") {
			continue
		}
		lines = append(lines, kubeYAMLLine{indent: indent, number: i + 1, text: t})
	}
	err := flush()
	return docs, err
}

type kubeYAMLParser struct {
	lines []kubeYAMLLine
	pos   int
}

func (p *kubeYAMLParser) error(message string) error {
	i := min(p.pos, len(p.lines)-1)
	return fmt.Errorf("YAML 第 %d 行: %s", p.lines[i].number, message)
}

func kubeYAMLSequence(s string) bool { return s == "-" || strings.HasPrefix(s, "- ") }

func (p *kubeYAMLParser) block(indent, depth int) (any, error) {
	if depth > kubeYAMLDepth {
		return nil, p.error("嵌套超过上限")
	}
	if !kubeYAMLSequence(p.lines[p.pos].text) {
		if strings.HasPrefix(p.lines[p.pos].text, "{") || strings.HasPrefix(p.lines[p.pos].text, "[") {
			line := p.lines[p.pos].text
			p.pos++
			return kubeYAMLScalar(line, depth)
		}
		return p.mapping(indent, depth)
	}
	var out []any
	for p.pos < len(p.lines) && p.lines[p.pos].indent == indent && kubeYAMLSequence(p.lines[p.pos].text) {
		entry := p.lines[p.pos]
		t := strings.TrimLeft(entry.text[1:], " ")
		if t != "" {
			if _, _, ok := kubeYAMLPair(t, false); ok && !strings.HasPrefix(t, "{") && !strings.HasPrefix(t, "[") {
				p.lines[p.pos].indent += len(entry.text) - len(t)
				p.lines[p.pos].text = t
				obj, err := p.mapping(p.lines[p.pos].indent, depth+1)
				if err != nil {
					return nil, err
				}
				out = append(out, obj)
				continue
			}
		}
		p.pos++
		value, err := p.value(t, indent, depth, false)
		if err != nil {
			return nil, err
		}
		out = append(out, value)
	}
	return out, nil
}

func (p *kubeYAMLParser) mapping(indent, depth int) (map[string]any, error) {
	m := make(map[string]any)
	if depth > kubeYAMLDepth {
		return nil, p.error("嵌套超过上限")
	}
	for p.pos < len(p.lines) && p.lines[p.pos].indent == indent && !kubeYAMLSequence(p.lines[p.pos].text) {
		key, value, ok := kubeYAMLPair(p.lines[p.pos].text, false)
		if !ok {
			return nil, p.error("期望键值对")
		}
		key, err := kubeYAMLKey(key, depth)
		if err != nil {
			return nil, p.error(err.Error())
		}
		if _, exists := m[key]; exists {
			return nil, p.error("重复键")
		}
		p.pos++
		node, err := p.value(value, indent, depth, true)
		if err != nil {
			return nil, err
		}
		m[key] = node
	}
	return m, nil
}

func (p *kubeYAMLParser) value(text string, indent, depth int, indentlessSequence bool) (any, error) {
	if text == "" {
		if p.pos < len(p.lines) && (p.lines[p.pos].indent > indent ||
			indentlessSequence && p.lines[p.pos].indent == indent && kubeYAMLSequence(p.lines[p.pos].text)) {
			return p.block(p.lines[p.pos].indent, depth+1)
		}
		return nil, nil
	}
	if (text[0] == '|' || text[0] == '>') && len(text) <= 3 && strings.Trim(text[1:], "+-123456789") == "" {
		sep := "\n"
		if text[0] == '>' {
			sep = " "
		}
		var parts []string
		for p.pos < len(p.lines) && p.lines[p.pos].indent > indent {
			parts = append(parts, p.lines[p.pos].text)
			p.pos++
		}
		return strings.Join(parts, sep), nil
	}
	if text[0] == '[' || text[0] == '{' {
		depth := kubeYAMLFlowBalance(text)
		var flow strings.Builder
		flow.WriteString(text)
		for depth > 0 && p.pos < len(p.lines) && (p.lines[p.pos].indent > indent ||
			p.lines[p.pos].indent == indent && strings.HasPrefix(p.lines[p.pos].text, "]") ||
			p.lines[p.pos].indent == indent && strings.HasPrefix(p.lines[p.pos].text, "}")) {
			part := p.lines[p.pos].text
			flow.WriteByte(' ')
			flow.WriteString(part)
			depth += kubeYAMLFlowBalance(part)
			p.pos++
		}
		text = flow.String()
	}
	node, err := kubeYAMLScalar(text, depth)
	if err != nil {
		return nil, p.error(err.Error())
	}
	return node, nil
}

func kubeYAMLKey(text string, depth int) (string, error) {
	if text == "" || text == "<<" {
		return "", errors.New("不支持空键或 YAML 合并键")
	}
	if text[0] != '"' && text[0] != '\'' {
		return text, nil
	}
	value, err := kubeYAMLScalar(text, depth)
	if err != nil {
		return "", err
	}
	key, ok := value.(string)
	if !ok {
		return "", errors.New("无效映射键")
	}
	return key, nil
}

func kubeYAMLScan(s string, visit func(int, byte) bool) {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if quote == '"' && c == '\\' {
				i++
				continue
			}
			if c == quote {
				if quote == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				quote = 0
			}
			continue
		}
		if (c == '\'' || c == '"') && (i == 0 || strings.ContainsRune(" \t:,[{", rune(s[i-1]))) {
			quote = c
			continue
		}
		if !visit(i, c) {
			return
		}
	}
}

func kubeYAMLComment(s string) string {
	end := len(s)
	kubeYAMLScan(s, func(i int, c byte) bool {
		if c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			end = i
			return false
		}
		return true
	})
	return s[:end]
}

func kubeYAMLPair(s string, flow bool) (key, value string, ok bool) {
	kubeYAMLScan(s, func(i int, c byte) bool {
		if c == ':' && (i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' || flow && (i > 0 && (s[i-1] == '"' || s[i-1] == '\''))) {
			key, value, ok = strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:]), true
			return false
		}
		return c != '[' && c != '{'
	})
	return
}

func kubeYAMLFlowBalance(s string) int {
	n := 0
	kubeYAMLScan(s, func(_ int, c byte) bool {
		switch c {
		case '[', '{':
			n++
		case ']', '}':
			n--
		}
		return true
	})
	return n
}

func splitKubeYAMLFlow(s string) []string {
	var out []string
	start, n := 0, 0
	kubeYAMLScan(s, func(i int, c byte) bool {
		switch c {
		case '[', '{':
			n++
		case ']', '}':
			n--
		case ',':
			if n == 0 {
				out = append(out, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
		return true
	})
	if tail := strings.TrimSpace(s[start:]); tail != "" {
		out = append(out, tail)
	}
	return out
}

func kubeYAMLScalar(s string, depth int) (any, error) {
	if depth > kubeYAMLDepth {
		return nil, errors.New("嵌套超过上限")
	}
	if s == "" || strings.EqualFold(s, "null") || s == "~" {
		return nil, nil
	}
	switch s[0] {
	case '!', '&', '*':
		return nil, errors.New("不支持 YAML 标签、锚点或别名")
	case '\'':
		if len(s) < 2 || s[len(s)-1] != '\'' {
			return nil, errors.New("单引号未闭合")
		}
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	case '"':
		if len(s) < 2 || s[len(s)-1] != '"' {
			return nil, errors.New("双引号未闭合")
		}
		return strconv.Unquote(strings.ReplaceAll(s, "\\/", "/"))
	case '[':
		if s[len(s)-1] != ']' {
			return nil, errors.New("内联序列未闭合")
		}
		items := splitKubeYAMLFlow(s[1 : len(s)-1])
		out := make([]any, 0, len(items))
		for _, item := range items {
			value, err := kubeYAMLScalar(item, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, value)
		}
		return out, nil
	case '{':
		if s[len(s)-1] != '}' {
			return nil, errors.New("内联映射未闭合")
		}
		m := make(map[string]any)
		for _, item := range splitKubeYAMLFlow(s[1 : len(s)-1]) {
			k, v, ok := kubeYAMLPair(item, true)
			if !ok {
				return nil, errors.New("无效内联键值对")
			}
			key, err := kubeYAMLKey(k, depth)
			if err != nil {
				return nil, err
			}
			if _, exists := m[key]; exists {
				return nil, errors.New("重复键")
			}
			val, err := kubeYAMLScalar(v, depth+1)
			if err != nil {
				return nil, err
			}
			m[key] = val
		}
		return m, nil
	}
	switch strings.ToLower(s) {
	case "true", "yes", "on":
		return true, nil
	case "false", "no", "off":
		return false, nil
	}
	return s, nil
}
