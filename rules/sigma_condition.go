package rules

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

type sigmaCondition struct {
	yaraParser
	selections map[string]sigmaPredicate
}

func parseSigmaCondition(input string, selections map[string]sigmaPredicate) (sigmaPredicate, error) {
	input = strings.NewReplacer("(", " ( ", ")", " ) ").Replace(input)
	tokens := strings.FieldsFunc(input, unicode.IsSpace)
	if len(tokens) > 512 {
		return nil, fmt.Errorf("Sigma condition exceeds 512 tokens")
	}
	c := sigmaCondition{yaraParser{tokens}, selections}
	p, err := c.expr(0)
	if err == nil && c.peek() != "" {
		err = fmt.Errorf("unsupported Sigma condition near %q", c.peek())
	}
	return p, err
}

func (c *sigmaCondition) expr(depth int) (sigmaPredicate, error) {
	lhs, err := c.conj(depth)
	for err == nil && c.take("or") {
		var rhs sigmaPredicate
		rhs, err = c.conj(depth)
		lhs = sigmaGroup([]sigmaPredicate{lhs, rhs}, false)
	}
	return lhs, err
}

func (c *sigmaCondition) conj(depth int) (sigmaPredicate, error) {
	lhs, err := c.atom(depth)
	for err == nil && c.take("and") {
		var rhs sigmaPredicate
		rhs, err = c.atom(depth)
		lhs = sigmaGroup([]sigmaPredicate{lhs, rhs}, true)
	}
	return lhs, err
}

func (c *sigmaCondition) atom(depth int) (sigmaPredicate, error) {
	if depth > 64 {
		return nil, fmt.Errorf("Sigma condition nesting exceeds 64")
	}
	t := c.next()
	switch {
	case t == "(":
		p, err := c.expr(depth + 1)
		if err == nil && !c.take(")") {
			err = fmt.Errorf("expected closing Sigma condition parenthesis")
		}
		return p, err
	case t == "not":
		p, err := c.atom(depth + 1)
		return func(e SigmaEvent) sigmaTruth { return p(e).not() }, err
	case c.take("of"):
		target := c.next()
		if target != "them" && (!strings.HasSuffix(target, "*") || strings.Count(target, "*") != 1) {
			return nil, fmt.Errorf("unsupported Sigma selection set %q", target)
		}
		var names []string
		for name := range c.selections {
			if target == "them" && !strings.HasPrefix(name, "_") || target != "them" && strings.HasPrefix(name, strings.TrimSuffix(target, "*")) {
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			return nil, fmt.Errorf("Sigma selection set %q matches no selections", target)
		}
		sort.Strings(names)
		need := len(names)
		if t != "all" {
			n, err := strconv.Atoi(t)
			if err != nil || n < 1 || n > len(names) {
				return nil, fmt.Errorf("invalid Sigma selection quantifier %q", t)
			}
			need = n
		}
		return func(e SigmaEvent) sigmaTruth {
			known, possible := 0, 0
			for _, name := range names {
				switch c.selections[name](e) {
				case sigmaTrue:
					known++
					possible++
					if known == need {
						return sigmaTrue
					}
				case sigmaUnknown:
					possible++
				}
			}
			if possible >= need {
				return sigmaUnknown
			}
			return sigmaFalse
		}, nil
	default:
		p := c.selections[t]
		if p == nil {
			return nil, fmt.Errorf("unknown Sigma selection %q", t)
		}
		return p, nil
	}
}
