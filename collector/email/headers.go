package email

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"net/mail"
	"net/netip"
	"net/textproto"
	"regexp"
	"strings"
	"time"

	"guardian/collector/shared"
)

// HeaderSummary holds parsed mail header fields and authentication verdicts.
type HeaderSummary struct {
	From          string    `json:"from,omitempty"`
	FromDisplay   string    `json:"fromDisplay,omitempty"`
	FromAddr      string    `json:"fromAddr,omitempty"`
	FromDomain    string    `json:"fromDomain,omitempty"`
	ReplyTo       string    `json:"replyTo,omitempty"`
	ReplyToAddr   string    `json:"replyToAddr,omitempty"`
	ReplyToDom    string    `json:"replyToDomain,omitempty"`
	ReturnPath    string    `json:"returnPath,omitempty"`
	ReturnDom     string    `json:"returnPathDomain,omitempty"`
	To            string    `json:"to,omitempty"`
	Subject       string    `json:"subject,omitempty"`
	Date          string    `json:"date,omitempty"`
	DateTime      time.Time `json:"-"`
	MessageID     string    `json:"messageId,omitempty"`
	SPF           string    `json:"spf,omitempty"`
	DKIM          string    `json:"dkim,omitempty"`
	DMARC         string    `json:"dmarc,omitempty"`
	OriginIPs     []string  `json:"originIPs,omitempty"`
	ReceivedHops  int       `json:"receivedHops"`
	IsMailingList bool      `json:"isMailingList,omitempty"`
}

var (
	reAuthSPF   = regexp.MustCompile(`(?i)\bspf\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b`)
	reAuthDKIM  = regexp.MustCompile(`(?i)\bdkim\s*=\s*(pass|fail|neutral|none|policy|temperror|permerror)\b`)
	reAuthDMARC = regexp.MustCompile(`(?i)\bdmarc\s*=\s*(pass|fail|bestguesspass|none|temperror|permerror)\b`)
	reRecSPF    = regexp.MustCompile(`(?i)^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b`)
	reEmailAddr = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@([A-Za-z0-9\-]+\.)+[A-Za-z]{2,}`)
	reIPv4Token = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

	freeWebmailDomains = map[string]bool{
		"gmail.com":      true,
		"googlemail.com": true,
		"outlook.com":    true,
		"hotmail.com":    true,
		"live.com":       true,
		"yahoo.com":      true,
		"qq.com":         true,
		"163.com":        true,
		"126.com":        true,
		"sina.com":       true,
		"foxmail.com":    true,
		"proton.me":      true,
		"protonmail.com": true,
		"yandex.com":     true,
		"yandex.ru":      true,
		"mail.ru":        true,
		"icloud.com":     true,
	}
)

var rfc2047Decoder = mime.WordDecoder{
	CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
		// Pass through raw bytes for charsets outside stdlib UTF-8/ISO-8859-1/US-ASCII
		// so RFC 2047 words never fail to decode; UTF-8/ASCII cover the vast majority.
		raw, err := io.ReadAll(input)
		if err != nil {
			return nil, err
		}
		return bytes.NewReader(raw), nil
	},
}

// DecodeHeaderValue decodes RFC 2047 encoded-words (=?UTF-8?B?...?= / =?UTF-8?Q?...?=).
func DecodeHeaderValue(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || !strings.Contains(s, "=?") {
		return s
	}
	if decoded, err := rfc2047Decoder.DecodeHeader(s); err == nil {
		return strings.TrimSpace(decoded)
	}
	// Fallback: manually decode UTF-8 Base64 encoded-words if malformed spacing broke stdlib.
	reB64 := regexp.MustCompile(`(?i)=\?utf-?8\?b\?([A-Za-z0-9+/=]+)\?=`)
	out := reB64.ReplaceAllStringFunc(s, func(m string) string {
		sub := reB64.FindStringSubmatch(m)
		if len(sub) != 2 {
			return m
		}
		b, err := base64.StdEncoding.DecodeString(sub[1])
		if err != nil {
			return m
		}
		return string(b)
	})
	return strings.TrimSpace(out)
}

// ParseHeaders extracts structured metadata and auth results from mail.Header.
func ParseHeaders(h mail.Header) HeaderSummary {
	var hs HeaderSummary
	hs.From = DecodeHeaderValue(h.Get("From"))
	hs.FromDisplay, hs.FromAddr = parseSingleAddress(hs.From)
	hs.FromDomain = emailDomain(hs.FromAddr)

	hs.ReplyTo = DecodeHeaderValue(h.Get("Reply-To"))
	_, hs.ReplyToAddr = parseSingleAddress(hs.ReplyTo)
	hs.ReplyToDom = emailDomain(hs.ReplyToAddr)

	hs.ReturnPath = strings.TrimSpace(h.Get("Return-Path"))
	_, rpAddr := parseSingleAddress(hs.ReturnPath)
	hs.ReturnDom = emailDomain(rpAddr)

	hs.To = DecodeHeaderValue(h.Get("To"))
	hs.Subject = DecodeHeaderValue(h.Get("Subject"))
	hs.MessageID = strings.TrimSpace(h.Get("Message-ID"))

	rawDate := strings.TrimSpace(h.Get("Date"))
	if rawDate != "" {
		if t, err := mail.ParseDate(rawDate); err == nil {
			hs.DateTime = t
			hs.Date = t.Local().Format("2006-01-02 15:04:05")
		} else if t, ok := shared.ParseFlexTime(rawDate); ok {
			hs.DateTime = t
			hs.Date = t.Format("2006-01-02 15:04:05")
		} else {
			hs.Date = rawDate
		}
	}

	if h.Get("List-Id") != "" || h.Get("List-Unsubscribe") != "" || h.Get("List-Post") != "" {
		hs.IsMailingList = true
	} else if prec := strings.ToLower(strings.TrimSpace(h.Get("Precedence"))); prec == "list" || prec == "bulk" {
		hs.IsMailingList = true
	}

	// Parse Authentication-Results and ARC-Authentication-Results (topmost first).
	mh := textproto.MIMEHeader(h)
	for _, key := range []string{"Authentication-Results", "ARC-Authentication-Results"} {
		for _, val := range mh.Values(key) {
			if hs.SPF == "" {
				if m := reAuthSPF.FindStringSubmatch(val); len(m) == 2 {
					hs.SPF = strings.ToLower(m[1])
				}
			}
			if hs.DKIM == "" {
				if m := reAuthDKIM.FindStringSubmatch(val); len(m) == 2 {
					hs.DKIM = strings.ToLower(m[1])
				}
			}
			if hs.DMARC == "" {
				if m := reAuthDMARC.FindStringSubmatch(val); len(m) == 2 {
					hs.DMARC = strings.ToLower(m[1])
				}
			}
		}
	}
	if hs.SPF == "" {
		for _, val := range mh.Values("Received-SPF") {
			if m := reRecSPF.FindStringSubmatch(val); len(m) == 2 {
				hs.SPF = strings.ToLower(m[1])
				break
			}
		}
	}

	// Extract originating external IPs from X-Originating-IP and Received chain.
	for _, ipVal := range mh.Values("X-Originating-IP") {
		for _, ip := range extractExternalIPs(ipVal) {
			hs.OriginIPs = appendUnique(hs.OriginIPs, ip)
		}
	}
	received := mh.Values("Received")
	hs.ReceivedHops = len(received)
	// Walk Received from bottom (earliest hop) to top so originating IP comes first.
	for i := len(received) - 1; i >= 0; i-- {
		for _, ip := range extractExternalIPs(received[i]) {
			hs.OriginIPs = appendUnique(hs.OriginIPs, ip)
		}
	}
	return hs
}

// ScoreHeaders evaluates SPF/DKIM/DMARC failures, spoofing, BEC reply-to hijacking, and IDN abuse.
func ScoreHeaders(hs HeaderSummary, acc *shared.RiskAccumulator) {
	// 1. Authentication failures (SPF / DKIM / DMARC)
	authFailed := false
	switch hs.DMARC {
	case "fail":
		acc.Add(40, "DMARC 校验失败 (dmarc=fail)")
		authFailed = true
	}
	switch hs.SPF {
	case "fail":
		acc.Add(30, "SPF 校验失败 (spf=fail)")
		authFailed = true
	case "softfail":
		acc.Add(15, "SPF 软失败 (spf=softfail)")
	case "permerror":
		acc.Add(10, "SPF 记录配置错误 (spf=permerror)")
	}
	switch hs.DKIM {
	case "fail":
		acc.Add(25, "DKIM 签名校验失败 (dkim=fail)")
		authFailed = true
	}

	// 1b. Explicitly empty angle-bracket From address (e.g. From: "Facebook" <> or < >)
	// Avoids false positives on internal Exchange X.500 DN strings in .msg files.
	if hs.FromAddr == "" && hasEmptyAngleAddr(hs.From) {
		acc.Add(50, "From 头包含空发件人地址 <>("+hs.From+")，疑似发件人伪造")
		if hs.ReplyToDom != "" {
			acc.Add(20, "空发件人地址但指定 Reply-To 域("+hs.ReplyToDom+")")
		}
	}

	// 1c. Invisible / variation-selector / zero-width / BiDi chars or mixed-script homoglyphs in From display name
	if hasInvisibleSpoofRune(hs.FromDisplay) {
		acc.Add(50, "发件人显示名包含不可见/变体选择符欺骗字符("+hs.FromDisplay+")")
	}
	if hasMixedScriptHomoglyph(hs.FromDisplay) {
		acc.Add(45, "发件人显示名包含跨语种同形异义字符混淆("+hs.FromDisplay+")")
	}

	// 2. Display-name email spoofing: e.g. "ceo@corp.com" <attacker@evil.tld>
	if hs.FromDisplay != "" && hs.FromDomain != "" {
		if embedded := reEmailAddr.FindString(hs.FromDisplay); embedded != "" {
			embDom := emailDomain(embedded)
			if embDom != "" && !sameOrgDomain(embDom, hs.FromDomain) {
				acc.Add(45, "发件人显示名伪装为其他邮箱("+embedded+"，实际域 "+hs.FromDomain+")")
			}
		}
	}

	// 3. Reply-To domain mismatch (BEC / credential-reply hijacking)
	// Mailing lists and newsletters legitimately set Reply-To to the list address.
	if hs.ReplyToDom != "" && hs.FromDomain != "" && !sameOrgDomain(hs.ReplyToDom, hs.FromDomain) {
		if freeWebmailDomains[hs.ReplyToDom] && !freeWebmailDomains[hs.FromDomain] {
			acc.Add(40, "Reply-To 指向个人免费邮箱("+hs.ReplyToAddr+")，与企业发件域("+hs.FromDomain+")不一致，疑似 BEC 钓鱼")
		} else if authFailed {
			acc.Add(25, "Reply-To 域("+hs.ReplyToDom+")与发件域("+hs.FromDomain+")不一致且邮件认证失败")
		} else if !hs.IsMailingList {
			acc.Add(15, "Reply-To 域("+hs.ReplyToDom+")与发件域("+hs.FromDomain+")不一致")
		}
	}

	// 4. Return-Path mismatch: always score when auth failed; suppress benign mismatch on mailing lists/newsletters.
	if hs.ReturnDom != "" && hs.FromDomain != "" && !sameOrgDomain(hs.ReturnDom, hs.FromDomain) {
		if authFailed {
			acc.Add(20, "Return-Path 域("+hs.ReturnDom+")与 From 域("+hs.FromDomain+")不一致且认证失败")
		} else if !hs.IsMailingList && hs.DMARC != "pass" && hs.DKIM != "pass" && hs.SPF != "pass" {
			acc.Add(15, "Return-Path 域("+hs.ReturnDom+")与 From 域("+hs.FromDomain+")不一致且无有效 SPF/DKIM/DMARC 通过记录")
		}
	}

	// 5. Punycode / IDN homograph in sender or reply-to domain
	if strings.Contains(hs.FromDomain, "xn--") {
		acc.Add(35, "发件人域名包含 Punycode 国际化编码("+hs.FromDomain+")，疑似同形字仿冒")
	}
	if strings.Contains(hs.ReplyToDom, "xn--") && hs.ReplyToDom != hs.FromDomain {
		acc.Add(30, "Reply-To 域名包含 Punycode("+hs.ReplyToDom+")")
	}
}

// hasEmptyAngleAddr reports whether the final unquoted angle-bracket addr-spec
// in a From header is empty (allowing trailing whitespace or RFC 5322 comments).
func hasEmptyAngleAddr(s string) bool {
	var inQuote, escaped bool
	lastOpen := -1
	for i := 0; i < len(s); i++ {
		if escaped {
			escaped = false
			continue
		}
		if s[i] == '\\' && inQuote {
			escaped = true
			continue
		}
		if s[i] == '"' {
			inQuote = !inQuote
			continue
		}
		if !inQuote && s[i] == '<' {
			lastOpen = i
		}
	}
	if lastOpen < 0 {
		return false
	}
	closeRel := strings.IndexByte(s[lastOpen+1:], '>')
	if closeRel < 0 {
		return false
	}
	if strings.TrimSpace(s[lastOpen+1:lastOpen+1+closeRel]) != "" {
		return false
	}
	rest := strings.TrimSpace(s[lastOpen+1+closeRel+1:])
	for len(rest) > 0 {
		if rest[0] != '(' {
			return false
		}
		depth := 0
		end := -1
		for i := 0; i < len(rest); i++ {
			if rest[i] == '\\' && i+1 < len(rest) {
				i++
				continue
			}
			if rest[i] == '(' {
				depth++
			} else if rest[i] == ')' {
				depth--
				if depth == 0 {
					end = i
					break
				}
			}
		}
		if end < 0 {
			return false
		}
		rest = strings.TrimSpace(rest[end+1:])
	}
	return true
}

func hasInvisibleSpoofRune(s string) bool {
	for _, r := range s {
		switch {
		case r == 0x00AD: // soft hyphen
			return true
		case r == 0x200B: // zero-width space (excludes ZWNJ/ZWJ used in Persian/emoji)
			return true
		case r >= 0x202A && r <= 0x202E: // BiDi override/embedding
			return true
		case r >= 0x2060 && r <= 0x2069: // word joiner / BiDi isolate
			return true
		case r >= 0xE0100 && r <= 0xE01EF: // variation selectors supplement (excludes BMP U+FE0E/U+FE0F emoji selectors)
			return true
		}
	}
	return false
}

func hasMixedScriptHomoglyph(s string) bool {
	for _, tok := range strings.Fields(s) {
		var hasLatin, hasConfusable bool
		for _, r := range tok {
			switch {
			case (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z'):
				hasLatin = true
			case (r >= 0x0370 && r <= 0x03FF) || // Greek
				(r >= 0x0400 && r <= 0x052F) || // Cyrillic
				(r >= 0x13A0 && r <= 0x13FF): // Cherokee
				hasConfusable = true
			}
		}
		if hasLatin && hasConfusable {
			return true
		}
	}
	return false
}

func parseSingleAddress(raw string) (display, addr string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	if a, err := mail.ParseAddress(raw); err == nil {
		return strings.TrimSpace(a.Name), strings.ToLower(strings.TrimSpace(a.Address))
	}
	if m := reEmailAddr.FindString(raw); m != "" {
		addr = strings.ToLower(m)
		idx := strings.Index(raw, m)
		if idx > 0 {
			display = strings.Trim(strings.TrimSpace(raw[:idx]), `"<>' `)
		}
		return display, addr
	}
	return "", ""
}

func emailDomain(addr string) string {
	idx := strings.LastIndexByte(addr, '@')
	if idx < 0 || idx+1 >= len(addr) {
		return ""
	}
	return strings.ToLower(strings.Trim(strings.TrimSpace(addr[idx+1:]), ">"))
}

// sameOrgDomain compares two domains by exact match or shared registrable suffix (e.g. mail.corp.com vs corp.com).
func sameOrgDomain(a, b string) bool {
	a = strings.ToLower(strings.TrimSuffix(a, "."))
	b = strings.ToLower(strings.TrimSuffix(b, "."))
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	if strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a) {
		return true
	}
	return baseDomain(a) == baseDomain(b)
}

func baseDomain(d string) string {
	parts := strings.Split(d, ".")
	if len(parts) <= 2 {
		return d
	}
	// Handle common two-level public suffixes like .com.cn, .co.uk, .org.cn, .gov.cn.
	last2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	switch last2 {
	case "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "co.uk", "org.uk", "ac.uk", "co.jp", "com.hk", "com.tw", "com.au":
		if len(parts) >= 3 {
			return parts[len(parts)-3] + "." + last2
		}
	}
	return last2
}

func extractExternalIPs(s string) []string {
	var out []string
	for _, m := range reIPv4Token.FindAllString(s, -1) {
		ip, err := netip.ParseAddr(m)
		if err != nil || !ip.Is4() {
			continue
		}
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
			continue
		}
		out = appendUnique(out, ip.String())
	}
	return out
}
