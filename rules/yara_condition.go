package rules

import (
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"
)

type yaraCondition struct {
	yaraParser
	patterns []yaraPattern
	memory   bool
	negation int
}

func (c *yaraCondition) expr(depth int) (yaraPredicate, error) {
	if depth > 64 {
		return nil, fmt.Errorf("condition nesting exceeds 64")
	}
	lhs, err := c.conjunction(depth)
	for err == nil && c.take("or") {
		var rhs yaraPredicate
		rhs, err = c.conjunction(depth)
		left := lhs
		lhs = func(s yaraState) bool { return left(s) || rhs(s) }
	}
	return lhs, err
}

func (c *yaraCondition) conjunction(depth int) (yaraPredicate, error) {
	lhs, err := c.atom(depth)
	for err == nil && c.take("and") {
		var rhs yaraPredicate
		rhs, err = c.atom(depth)
		left := lhs
		lhs = func(s yaraState) bool { return left(s) && rhs(s) }
	}
	return lhs, err
}

func (c *yaraCondition) atom(depth int) (yaraPredicate, error) {
	if depth > 64 {
		return nil, fmt.Errorf("condition nesting exceeds 64")
	}
	t := c.next()
	switch {
	case t == "(":
		p, err := c.expr(depth + 1)
		if err == nil && !c.take(")") {
			err = fmt.Errorf("expected closing condition parenthesis")
		}
		return p, err
	case t == "not":
		c.memory = false
		c.negation++
		p, err := c.atom(depth + 1)
		c.negation--
		return func(s yaraState) bool { return !p(s) }, err
	case t == "true" || t == "false":
		c.memory = false
		return func(yaraState) bool { return t == "true" }, nil
	case c.take("of"):
		return c.of(t)
	case strings.HasPrefix(t, "$"):
		ids := c.selectPatterns(t, false)
		if len(ids) != 1 {
			return nil, fmt.Errorf("unknown string %q", t)
		}
		if c.take("at") {
			c.memory = false
			offset, err := yaraInteger(c.next())
			pattern := c.patterns[ids[0]]
			if err != nil || offset < 0 || pattern.literal == nil {
				return nil, fmt.Errorf("at requires a text string and a constant nonnegative offset")
			}
			return func(s yaraState) bool {
				return offset <= int64(len(s.data)) && pattern.textAt(s.data, int(offset))
			}, nil
		}
		return func(s yaraState) bool { return s.counts[ids[0]] > 0 }, nil
	default:
		c.memory = false
		lhs, err := c.operand(t)
		if err != nil {
			return nil, err
		}
		op := c.next()
		switch op {
		case "<", "<=", ">", ">=", "==", "!=":
		default:
			return nil, fmt.Errorf("unsupported numeric comparison %q", op)
		}
		rhs, err := c.operand(c.next())
		return func(s yaraState) bool {
			a, oka := lhs(s)
			b, okb := rhs(s)
			if !oka || !okb {
				return false
			}
			switch op {
			case "<":
				return a < b
			case "<=":
				return a <= b
			case ">":
				return a > b
			case ">=":
				return a >= b
			case "!=":
				return a != b
			default:
				return a == b
			}
		}, err
	}
}

func (c *yaraCondition) selectPatterns(name string, wildcard bool) (ids []int) {
	if name == "$" || !strings.HasPrefix(name, "$") {
		return nil
	}
	prefix := wildcard && strings.HasSuffix(name, "*")
	for i, p := range c.patterns {
		if p.name == name || prefix && strings.HasPrefix(p.name, strings.TrimSuffix(name, "*")) && p.name != "$" {
			ids = append(ids, i)
			c.memory = c.memory && p.memory
		}
	}
	return
}

func (c *yaraCondition) of(t string) (yaraPredicate, error) {
	var ids []int
	if c.take("them") {
		for i, p := range c.patterns {
			ids = append(ids, i)
			c.memory = c.memory && p.memory
		}
	} else if c.take("(") {
		seen := map[int]bool{}
		for {
			name := c.next()
			selected := c.selectPatterns(name, true)
			if len(selected) == 0 {
				return nil, fmt.Errorf("unknown string set %q", name)
			}
			for _, i := range selected {
				if !seen[i] {
					seen[i] = true
					ids = append(ids, i)
				}
			}
			if !c.take(",") {
				break
			}
		}
		if !c.take(")") {
			return nil, fmt.Errorf("expected closing string set parenthesis")
		}
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("empty or unsupported string set")
	}
	var need int
	switch t {
	case "any":
		need = 1
	case "all":
		need = len(ids)
	case "none":
		c.memory = false
	default:
		n, err := strconv.Atoi(t)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("unsupported string quantifier %q", t)
		}
		need = n
	}
	if need == 0 {
		c.memory = false
	}
	return func(s yaraState) bool {
		n := 0
		for _, i := range ids {
			if s.counts[i] > 0 {
				n++
			}
		}
		if need == 0 {
			return n == 0
		}
		return n >= need
	}, nil
}

type yaraOperand func(yaraState) (int64, bool)

func (c *yaraCondition) operand(t string) (yaraOperand, error) {
	switch {
	case t == "filesize":
		return func(s yaraState) (int64, bool) { return int64(len(s.data)), true }, nil
	case strings.HasPrefix(t, "#"):
		ids := c.selectPatterns("$"+t[1:], false)
		if len(ids) != 1 || c.patterns[ids[0]].literal == nil {
			return nil, fmt.Errorf("count requires a named text string: %q", t)
		}
		c.patterns[ids[0]].count = true
		return func(s yaraState) (int64, bool) { return int64(s.counts[ids[0]]), true }, nil
	case t == "uint8" || t == "uint16" || t == "uint32" || t == "uint16be" || t == "uint32be":
		if c.negation > 0 {
			return nil, fmt.Errorf("negated numeric reads are unsupported")
		}
		if !c.take("(") {
			return nil, fmt.Errorf("expected numeric read offset")
		}
		offset, err := yaraInteger(c.next())
		if err != nil || offset < 0 || !c.take(")") {
			return nil, fmt.Errorf("numeric reads require a constant offset")
		}
		size := 1
		var order binary.ByteOrder = binary.LittleEndian
		if strings.HasSuffix(t, "be") {
			order = binary.BigEndian
		}
		if strings.HasPrefix(t, "uint16") {
			size = 2
		} else if strings.HasPrefix(t, "uint32") {
			size = 4
		}
		return func(s yaraState) (int64, bool) {
			if offset > int64(len(s.data)-size) {
				return 0, false
			}
			data := s.data[offset:]
			switch size {
			case 1:
				return int64(data[0]), true
			case 2:
				return int64(order.Uint16(data)), true
			default:
				return int64(order.Uint32(data)), true
			}
		}, nil
	default:
		if t == "-" {
			t += c.next()
		}
		value, err := yaraInteger(t)
		if err != nil {
			return nil, fmt.Errorf("unsupported YARA operand %q", t)
		}
		return func(yaraState) (int64, bool) { return value, true }, nil
	}
}

func yaraInteger(s string) (int64, error) {
	mult := int64(1)
	switch {
	case strings.HasSuffix(strings.ToUpper(s), "KB"):
		mult, s = 1<<10, s[:len(s)-2]
	case strings.HasSuffix(strings.ToUpper(s), "MB"):
		mult, s = 1<<20, s[:len(s)-2]
	}
	base := 10
	if strings.HasPrefix(strings.ToLower(strings.TrimPrefix(s, "-")), "0x") {
		base = 0
	}
	n, err := strconv.ParseInt(s, base, 64)
	if err != nil || n > math.MaxInt64/mult || n < math.MinInt64/mult {
		return 0, fmt.Errorf("invalid YARA integer %q", s)
	}
	return n * mult, nil
}
