package rules

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

type sigmaTruth uint8

const (
	sigmaFalse sigmaTruth = 1 << iota
	sigmaTrue
	sigmaUnknown = sigmaFalse | sigmaTrue
)

type sigmaPredicate func(SigmaEvent) sigmaTruth

func sigmaKnown(b bool) sigmaTruth {
	if b {
		return sigmaTrue
	}
	return sigmaFalse
}

func (v sigmaTruth) not() sigmaTruth {
	return (v&sigmaTrue)>>1 | (v&sigmaFalse)<<1
}

func sigmaGroup(predicates []sigmaPredicate, all bool) sigmaPredicate {
	return func(e SigmaEvent) sigmaTruth {
		want := sigmaKnown(!all)
		result := want.not()
		for _, p := range predicates {
			switch p(e) {
			case want:
				return want
			case sigmaUnknown:
				result = sigmaUnknown
			}
		}
		return result
	}
}

func compileSigmaSelection(n *yaml.Node, stream string, depth int) (sigmaPredicate, error) {
	if depth > 16 || len(n.Content) > 4096 {
		return nil, fmt.Errorf("selection too large")
	}
	var predicates []sigmaPredicate
	switch n.Kind {
	case yaml.MappingNode:
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			key, value := n.Content[i], n.Content[i+1]
			if key.Tag != "!!str" || seen[key.Value] {
				return nil, fmt.Errorf("invalid or duplicate field %q", key.Value)
			}
			seen[key.Value] = true
			p, err := compileSigmaField(key.Value, value, stream)
			if err != nil {
				return nil, err
			}
			predicates = append(predicates, p)
		}
	case yaml.SequenceNode:
		for _, child := range n.Content {
			if child.Kind != yaml.MappingNode && child.Tag != "!!str" {
				return nil, fmt.Errorf("selection list requires field maps or keyword strings")
			}
			p, err := compileSigmaSelection(child, stream, depth+1)
			if err != nil {
				return nil, err
			}
			predicates = append(predicates, p)
		}
	case yaml.ScalarNode:
		if n.Tag != "!!str" || n.Value == "" {
			return nil, fmt.Errorf("expected Sigma keyword")
		}
		p, err := sigmaText(n.Value, "contains", false)
		return func(e SigmaEvent) sigmaTruth {
			if e.schemaOnly {
				return sigmaUnknown
			}
			return sigmaKnown(p(e.Message))
		}, err
	default:
		return nil, fmt.Errorf("unsupported selection type")
	}
	if len(predicates) == 0 {
		return nil, fmt.Errorf("empty selection")
	}
	return sigmaGroup(predicates, n.Kind == yaml.MappingNode), nil
}

var sigmaSourceFields = map[string][]string{
	SigmaLinuxProcess: {"image", "commandline", "user", "uid", "pid", "ppid", "parentprocessid", "processid", "currentdirectory", "exe", "comm", "a0", "a1", "a2", "a3", "type", "key", "success", "cwd"},
	SigmaAuditd:       {"image", "commandline", "user", "uid", "auid", "gid", "euid", "pid", "ppid", "parentprocessid", "processid", "currentdirectory", "exe", "comm", "a0", "a1", "a2", "a3", "type", "key", "success", "cwd", "acct", "addr", "res", "op", "terminal", "hostname", "arch", "syscall", "cmd", "name"},
	SigmaAuth:         {"message", "provider_name", "user", "commandline", "src_ip", "sourceip"},
	SigmaWeb:          {"c-ip", "src_ip", "sourceip", "cs-uri", "cs-uri-stem", "cs-uri-query", "url", "sc-status", "status", "cs-user-agent", "cs(user-agent)", "useragent", "cs-host", "cs-method", "cs-referer", "cs(referer)", "message"},
}

func compileSigmaField(key string, n *yaml.Node, stream string) (sigmaPredicate, error) {
	parts := strings.Split(key, "|")
	field := strings.ToLower(parts[0])
	fields := sigmaSourceFields[stream]
	if field == "" || fields != nil && !slices.Contains(fields, field) {
		return nil, fmt.Errorf("unmapped field %q for %s", field, stream)
	}
	mode, transform, flags := "", "", ""
	var all, cased bool
	seen := map[string]bool{}
	for _, m := range parts[1:] {
		if seen[m] {
			return nil, fmt.Errorf("duplicate modifier %q", m)
		}
		seen[m] = true
		switch m {
		case "contains", "startswith", "endswith", "re", "exists":
			if mode != "" {
				return nil, fmt.Errorf("incompatible modifiers in %q", key)
			}
			mode = m
		case "cased":
			cased = true
		case "i", "m", "s":
			flags += m
		case "all":
			all = true
		case "base64", "base64offset":
			if transform != "" {
				return nil, fmt.Errorf("incompatible modifiers in %q", key)
			}
			transform = m
		default:
			return nil, fmt.Errorf("unsupported modifier %q", m)
		}
	}
	if (flags != "" && mode != "re") ||
		(mode == "exists" && (n.Tag != "!!bool" || len(parts) != 2)) ||
		(transform != "" && (mode == "re" || mode == "exists")) ||
		(transform == "base64offset" && mode != "contains") {
		return nil, fmt.Errorf("unsupported modifier combination in %q", key)
	}
	if mode == "exists" {
		var want bool
		if err := n.Decode(&want); err != nil {
			return nil, err
		}
		return sigmaFieldPredicate(field, func(_ string, ok bool) bool { return ok == want }), nil
	}
	values := []*yaml.Node{n}
	if n.Kind == yaml.SequenceNode {
		values = n.Content
	}
	if len(values) == 0 || len(values) > 4096 {
		return nil, fmt.Errorf("invalid value list for %q", key)
	}
	var predicates []sigmaPredicate
	for _, value := range values {
		if value.Kind != yaml.ScalarNode {
			return nil, fmt.Errorf("unsupported value type for %q", key)
		}
		switch value.Tag {
		case "!!null":
			if len(parts) != 1 {
				return nil, fmt.Errorf("null cannot use modifiers")
			}
			predicates = append(predicates, sigmaFieldPredicate(field, func(_ string, ok bool) bool { return !ok }))
		case "!!str", "!!int", "!!bool":
			var match func(string) bool
			var err error
			v := value.Value
			if value.Tag == "!!int" {
				var numeric int64
				if err := value.Decode(&numeric); err != nil {
					return nil, fmt.Errorf("invalid numeric value for %q", key)
				}
				v = fmt.Sprint(numeric)
			}
			switch {
			case mode == "re":
				if flags != "" {
					v = "(?" + flags + ")" + v
				}
				var re *regexp.Regexp
				re, err = regexp.Compile(v)
				if err == nil {
					match = re.MatchString
				}
			case transform == "base64offset":
				fragments := sigmaBase64Offsets(v)
				if len(fragments) != 3 {
					return nil, fmt.Errorf("base64offset requires at least one complete encoded fragment at each alignment")
				}
				match = func(s string) bool {
					return slices.ContainsFunc(fragments, func(fragment string) bool { return strings.Contains(s, fragment) })
				}
			default:
				if transform == "base64" {
					v, cased = base64.StdEncoding.EncodeToString([]byte(v)), true
				}
				match, err = sigmaText(v, mode, cased)
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}
			predicates = append(predicates, sigmaFieldPredicate(field, func(s string, ok bool) bool { return ok && match(s) }))
		default:
			return nil, fmt.Errorf("unsupported value tag %s for %q", value.Tag, key)
		}
	}
	return sigmaGroup(predicates, all), nil
}

func sigmaFieldPredicate(field string, match func(string, bool) bool) sigmaPredicate {
	return func(e SigmaEvent) sigmaTruth {
		if e.schemaOnly && field != "channel" && field != "eventid" {
			return sigmaUnknown
		}
		return sigmaKnown(match(sigmaValue(e, field)))
	}
}

func sigmaValue(e SigmaEvent, field string) (string, bool) {
	switch field {
	case "channel":
		return e.Channel, e.Channel != ""
	case "eventid":
		return fmt.Sprint(e.EventID), e.EventID != 0
	case "message":
		return e.Message, e.Message != ""
	default:
		s, ok := e.Fields[field]
		return s, ok
	}
}

func sigmaText(value, mode string, cased bool) (func(string) bool, error) {
	var re strings.Builder
	if cased {
		re.WriteString("(?s)")
	} else {
		re.WriteString("(?is)")
	}
	if mode != "contains" && mode != "endswith" {
		re.WriteByte('^')
	}
	start := 0
	for i := 0; i < len(value); i++ {
		if value[i] == '\\' && i+1 < len(value) && strings.ContainsRune("\\*?", rune(value[i+1])) {
			re.WriteString(regexp.QuoteMeta(value[start:i] + value[i+1:i+2]))
			i++
			start = i + 1
		} else if value[i] == '*' || value[i] == '?' {
			re.WriteString(regexp.QuoteMeta(value[start:i]))
			re.WriteByte('.')
			if value[i] == '*' {
				re.WriteByte('*')
			}
			start = i + 1
		}
	}
	re.WriteString(regexp.QuoteMeta(value[start:]))
	if mode != "contains" && mode != "startswith" {
		re.WriteByte('$')
	}
	r, err := regexp.Compile(re.String())
	if err != nil {
		return nil, err
	}
	return r.MatchString, nil
}

func sigmaBase64Offsets(s string) []string {
	var out []string
	for n := 0; n < 3; n++ {
		start := (n*8 + 5) / 6
		end := (n + len(s)) * 8 / 6
		if end <= start {
			return nil
		}
		v := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x00", n) + s))
		out = append(out, v[start:end])
	}
	return out
}
