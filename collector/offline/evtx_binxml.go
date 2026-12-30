package offline

import (
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

type xmlNode struct {
	name     string
	attrs    map[string]string
	text     string
	children []*xmlNode
}

func localXMLName(s string) string {
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		return s[i+1:]
	}
	return s
}

func (n *xmlNode) child(name string) *xmlNode {
	for _, c := range n.children {
		if localXMLName(c.name) == name {
			return c
		}
	}
	return nil
}

func (n *xmlNode) childText(name string) string {
	if c := n.child(name); c != nil {
		return c.text
	}
	return ""
}

type binXML struct {
	chunk  []byte
	budget int
}

type binCursor struct {
	*binXML
	pos, end int
	err      error
}

func (c *binCursor) fail(format string, args ...any) {
	if c.err == nil {
		c.err = fmt.Errorf("BinXML offset %#x: %s", c.pos, fmt.Sprintf(format, args...))
	}
}

func (c *binCursor) take(n int) []byte {
	if c.err != nil {
		return nil
	}
	if n < 0 || n > c.end-c.pos {
		c.fail("need %d bytes, only %d left", n, c.end-c.pos)
		return nil
	}
	p := c.chunk[c.pos : c.pos+n]
	c.pos += n
	return p
}

func (c *binCursor) num(n int) int {
	p := c.take(n)
	if p == nil {
		return 0
	}
	switch n {
	case 1:
		return int(p[0])
	case 2:
		return int(u16(p))
	default:
		return int(u32(p))
	}
}

func (c *binCursor) charge(n int) {
	c.budget -= n
	if c.budget < 0 {
		c.fail("expansion limit exceeded")
	}
}

func (c *binCursor) name() string {
	off := c.num(4)
	if c.err != nil {
		return ""
	}
	if off < evtxChunkHeader || off > len(c.chunk)-10 || off > c.pos {
		c.fail("invalid name reference %#x", off)
		return ""
	}
	n := 2 * int(u16(c.chunk[off+6:]))
	end := off + 8 + n
	if end > len(c.chunk)-2 || u16(c.chunk[end:]) != 0 || n == 0 {
		c.fail("invalid name at %#x", off)
		return ""
	}
	if off == c.pos {
		c.take(10 + n)
	}
	c.charge(n)
	return decodeUTF16(c.chunk[off+8 : end])
}

func decodeUTF16(data []byte) string {
	chars := make([]uint16, len(data)/2)
	for i := range chars {
		chars[i] = u16(data[i*2:])
	}
	return string(utf16.Decode(chars))
}

func (c *binCursor) text() string {
	n := c.num(2)
	c.charge(2 * n)
	return decodeUTF16(c.take(2 * n))
}

type binValue struct {
	typ        int
	start, end int
}

func (b *binXML) fragment(start, end int, values []binValue, nested bool, depth int) ([]*xmlNode, error) {
	c := binCursor{binXML: b, pos: start, end: end}
	nodes := c.document(values, nested, depth)
	return nodes, c.err
}

func (c *binCursor) document(values []binValue, nested bool, depth int) []*xmlNode {
	if depth > 64 {
		c.fail("nesting limit exceeded")
		return nil
	}
	var nodes []*xmlNode
	for c.err == nil && c.pos < c.end {
		c.charge(1)
		switch token := c.num(1); token {
		case 0:
			// Event records are rounded up to eight bytes; padding is undefined.
			if c.end-c.pos > 7 && !allZero(c.take(c.end-c.pos)) {
				c.fail("unexpected data after end marker")
			}
			return nodes
		case 0x0f:
			if version := c.take(3); version != nil && (version[0] != 1 || version[1] != 1 || version[2] != 0) {
				c.fail("unsupported fragment header")
			}
		case 0x0c:
			nodes = append(nodes, c.template(depth+1)...)
		case 0x01, 0x41:
			if n := c.element(token, values, nested, depth+1); n != nil {
				nodes = append(nodes, n)
			}
		case 0x0a:
			c.processingInstruction()
		default:
			c.fail("unexpected document token %#x", token)
		}
	}
	if !nested {
		c.fail("missing end marker")
	}
	return nodes
}

func (c *binCursor) processingInstruction() {
	c.name()
	if c.num(1) != 0x0b {
		c.fail("missing processing instruction data")
	}
	c.text()
}

func (c *binCursor) template(depth int) []*xmlNode {
	c.take(5) // version and template ID
	off := c.num(4)
	if c.err != nil {
		return nil
	}
	if off < evtxChunkHeader || off > len(c.chunk)-24 || off > c.pos {
		c.fail("invalid template reference %#x", off)
		return nil
	}
	size := int(u32(c.chunk[off+20:]))
	if size <= 0 || size > len(c.chunk)-off-24 {
		c.fail("invalid template length %d", size)
		return nil
	}
	if off == c.pos {
		c.take(24 + size)
	}
	count := c.num(4)
	if c.err != nil {
		return nil
	}
	if count < 0 || count > (c.end-c.pos)/4 {
		c.fail("invalid substitution count %d", count)
		return nil
	}
	c.charge(count)
	desc := c.take(4 * count)
	if c.err != nil {
		return nil
	}
	values := make([]binValue, count)
	for i := range values {
		d := desc[4*i:]
		start := c.pos
		c.take(int(u16(d)))
		if c.err != nil {
			return nil
		}
		values[i] = binValue{int(d[2]), start, c.pos}
	}
	nodes, err := c.fragment(off+24, off+24+size, values, false, depth)
	if err != nil {
		c.fail("%v", err)
	}
	return nodes
}

func (c *binCursor) element(token int, values []binValue, nested bool, depth int) *xmlNode {
	if depth > 64 {
		c.fail("nesting limit exceeded")
		return nil
	}
	c.charge(1)
	if !nested {
		c.take(2) // dependency identifier
	}
	size := c.num(4)
	if c.err != nil {
		return nil
	}
	if size <= 0 || size > c.end-c.pos {
		c.fail("invalid element size %d", size)
		return nil
	}
	outer := c.end
	c.end = c.pos + size
	defer func() { c.end = outer }()
	n := &xmlNode{name: c.name()}
	if token == 0x41 {
		n.attrs = c.attributes(values, depth)
	}
	switch c.num(1) {
	case 0x03:
		if c.pos != c.end {
			c.fail("unexpected data after empty element")
		}
		return n
	case 0x02:
	default:
		c.fail("missing close-start token")
		return nil
	}
	var text strings.Builder
	omit := false
	for c.err == nil && c.pos < c.end {
		switch token := c.num(1); token {
		case 0x04:
			if c.pos != c.end {
				c.fail("unexpected data after end element")
			}
			n.text = text.String()
			if omit {
				return nil
			}
			return n
		case 0x01, 0x41:
			if child := c.element(token, values, nested, depth+1); child != nil {
				n.children = append(n.children, child)
			}
		case 0x0a:
			c.processingInstruction()
		default:
			value, children, absent := c.value(token, values, depth)
			omit = omit || absent
			text.WriteString(value)
			n.children = append(n.children, children...)
		}
	}
	c.fail("missing end element")
	return nil
}

func (c *binCursor) attributes(values []binValue, depth int) map[string]string {
	size := c.num(4)
	if c.err != nil {
		return nil
	}
	if size < 0 || size > c.end-c.pos {
		c.fail("invalid attribute list length %d", size)
		return nil
	}
	outer := c.end
	c.end = c.pos + size
	defer func() { c.end = outer }()
	attrs := make(map[string]string)
	for c.err == nil && c.pos < c.end {
		if token := c.num(1); token != 0x06 && token != 0x46 {
			c.fail("unexpected attribute token %#x", token)
			break
		}
		name := c.name()
		var value strings.Builder
		absent := false
		for c.err == nil {
			token := c.num(1)
			part, children, omit := c.value(token, values, depth)
			if len(children) != 0 {
				c.fail("nested XML in attribute")
			}
			value.WriteString(part)
			absent = absent || omit
			if token&0x40 == 0 {
				break
			}
		}
		if !absent {
			attrs[name] = value.String()
		}
	}
	return attrs
}

func (c *binCursor) value(token int, values []binValue, depth int) (string, []*xmlNode, bool) {
	switch token {
	case 0x05, 0x45:
		if typ := c.num(1); typ != 1 {
			c.fail("unsupported inline value type %#x", typ)
			return "", nil, false
		}
		return c.text(), nil, false
	case 0x07, 0x47:
		return c.text(), nil, false
	case 0x08, 0x48:
		return string(rune(c.num(2))), nil, false
	case 0x09, 0x49:
		name := c.name()
		switch name {
		case "amp":
			return "&", nil, false
		case "lt":
			return "<", nil, false
		case "gt":
			return ">", nil, false
		case "quot":
			return "\"", nil, false
		case "apos":
			return "'", nil, false
		default:
			c.fail("unsupported entity %q", name)
		}
	case 0x0d, 0x0e:
		i, expected := c.num(2), c.num(1)
		if c.err != nil {
			return "", nil, false
		}
		if i >= len(values) {
			c.fail("invalid substitution index %d", i)
			return "", nil, false
		}
		v := values[i]
		if v.typ == 0 {
			return "", nil, token == 0x0e
		}
		// A template's SizeT substitutions carry the concrete width in the descriptor.
		if v.typ != expected && !(expected == 0x8e && v.typ == 0x0e) &&
			!(expected&0x7f == 0x10 && (v.typ&0x7f == 0x14 || v.typ&0x7f == 0x15) && expected&0x80 == v.typ&0x80) {
			c.fail("substitution %d type %#x, expected %#x", i, v.typ, expected)
			return "", nil, false
		}
		if v.typ == 0x21 {
			if v.start == v.end {
				return "", nil, false
			}
			nodes, err := c.fragment(v.start, v.end, nil, true, depth+1)
			if err != nil {
				c.fail("%v", err)
			}
			return "", nodes, false
		}
		c.charge(4 * (v.end - v.start))
		if c.err == nil {
			text, err := formatBinValue(v.typ, c.chunk[v.start:v.end])
			if err != nil {
				c.fail("substitution %d: %v", i, err)
			}
			return text, nil, false
		}
	default:
		c.fail("unexpected value token %#x", token)
	}
	return "", nil, false
}

var binWidths = [...]int{
	0, 0, 0, 1, 1, 2, 2, 4, 4, 8, 8, 4, 8, 4, 0, 16, 0, 8, 16, 0, 4, 8,
}

func formatBinValue(typ int, data []byte) (string, error) {
	if typ&0x80 != 0 {
		return formatBinArray(typ&0x7f, data)
	}
	if typ < len(binWidths) && binWidths[typ] != 0 && len(data) != binWidths[typ] {
		return "", fmt.Errorf("invalid length %d for value type %#x", len(data), typ)
	}
	switch typ {
	case 0:
		return "", nil
	case 1:
		if len(data)%2 != 0 {
			return "", fmt.Errorf("odd length for UTF-16 value")
		}
		return strings.TrimRight(decodeUTF16(data), "\x00"), nil
	case 2:
		// EVTX does not store the originating machine's ANSI code page.
		return strings.TrimRight(strings.ToValidUTF8(string(data), "\uFFFD"), "\x00"), nil
	case 3:
		return strconv.FormatInt(int64(int8(data[0])), 10), nil
	case 4:
		return strconv.FormatUint(uint64(data[0]), 10), nil
	case 5:
		return strconv.FormatInt(int64(int16(u16(data))), 10), nil
	case 6:
		return strconv.FormatUint(uint64(u16(data)), 10), nil
	case 7:
		return strconv.FormatInt(int64(int32(u32(data))), 10), nil
	case 8:
		return strconv.FormatUint(uint64(u32(data)), 10), nil
	case 9:
		return strconv.FormatInt(int64(u64(data)), 10), nil
	case 0x0a:
		return strconv.FormatUint(u64(data), 10), nil
	case 0x0b:
		return strconv.FormatFloat(float64(math.Float32frombits(u32(data))), 'g', -1, 32), nil
	case 0x0c:
		return strconv.FormatFloat(math.Float64frombits(u64(data)), 'g', -1, 64), nil
	case 0x0d:
		return strconv.FormatBool(u32(data) != 0), nil
	case 0x0e:
		return strings.ToUpper(hex.EncodeToString(data)), nil
	case 0x0f:
		return fmt.Sprintf("{%08x-%04x-%04x-%x-%x}", u32(data), u16(data[4:]), u16(data[6:]), data[8:10], data[10:]), nil
	case 0x10:
		switch len(data) {
		case 4:
			return formatBinValue(0x14, data)
		case 8:
			return formatBinValue(0x15, data)
		}
		return "", fmt.Errorf("invalid SizeT length %d", len(data))
	case 0x11:
		return filetime(u64(data)).Format(time.RFC3339Nano), nil
	case 0x12:
		year, month, day := int(u16(data)), time.Month(u16(data[2:])), int(u16(data[6:]))
		hour, minute, sec, ms := int(u16(data[8:])), int(u16(data[10:])), int(u16(data[12:])), int(u16(data[14:]))
		t := time.Date(year, month, day, hour, minute, sec, ms*1e6, time.UTC)
		if t.Year() != year || t.Month() != month || t.Day() != day || t.Hour() != hour || t.Minute() != minute || t.Second() != sec || ms >= 1000 {
			return "", fmt.Errorf("invalid SYSTEMTIME")
		}
		return t.Format(time.RFC3339Nano), nil
	case 0x13:
		if len(data) < 8 || len(data) != 8+4*int(data[1]) {
			return "", fmt.Errorf("invalid SID length %d", len(data))
		}
		authority := uint64(0)
		for _, b := range data[2:8] {
			authority = authority<<8 | uint64(b)
		}
		var sid strings.Builder
		fmt.Fprintf(&sid, "S-%d-%d", data[0], authority)
		for i := 8; i < len(data); i += 4 {
			fmt.Fprintf(&sid, "-%d", u32(data[i:]))
		}
		return sid.String(), nil
	case 0x14:
		return fmt.Sprintf("0x%x", u32(data)), nil
	case 0x15:
		return fmt.Sprintf("0x%x", u64(data)), nil
	default:
		return "", fmt.Errorf("unsupported value type %#x", typ)
	}
}

func formatBinArray(typ int, data []byte) (string, error) {
	switch typ {
	case 1:
		if len(data)%2 != 0 {
			return "", fmt.Errorf("odd length for UTF-16 array")
		}
		return strings.ReplaceAll(strings.TrimSuffix(decodeUTF16(data), "\x00"), "\x00", ", "), nil
	case 2:
		return strings.ReplaceAll(strings.TrimSuffix(strings.ToValidUTF8(string(data), string(utf8.RuneError)), "\x00"), "\x00", ", "), nil
	}
	if typ >= len(binWidths) || (typ != 0x13 && binWidths[typ] == 0) {
		return "", fmt.Errorf("unsupported array type %#x", typ)
	}
	var parts []string
	for len(data) > 0 {
		n := binWidths[typ]
		if typ == 0x13 && len(data) >= 8 {
			n = 8 + 4*int(data[1])
		}
		if n == 0 || n > len(data) {
			return "", fmt.Errorf("invalid array length for type %#x", typ)
		}
		part, err := formatBinValue(typ, data[:n])
		if err != nil {
			return "", err
		}
		parts = append(parts, part)
		data = data[n:]
	}
	return strings.Join(parts, ", "), nil
}
