package shared

import "strings"

func ScanYAML(s string, visit func(int, byte) bool) {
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

func YAMLWithoutComment(s string) string {
	end := len(s)
	ScanYAML(s, func(i int, c byte) bool {
		if c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			end = i
			return false
		}
		return true
	})
	return s[:end]
}

func YAMLPair(s string, flow bool) (key, value string, ok bool) {
	ScanYAML(s, func(i int, c byte) bool {
		if c == ':' && (i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' || flow && (i > 0 && (s[i-1] == '"' || s[i-1] == '\''))) {
			key, value, ok = strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:]), true
			return false
		}
		return c != '[' && c != '{'
	})
	return
}
