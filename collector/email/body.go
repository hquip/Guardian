package email

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"guardian/collector/shared"
)

// BodyAnalysis captures suspicious URLs, anchor spoofing, forms, and HTML smuggling signals.
type BodyAnalysis struct {
	URLs           []string `json:"urls,omitempty"`
	MismatchedURL  []string `json:"mismatchedUrls,omitempty"`
	SuspiciousURL  []string `json:"suspiciousUrls,omitempty"`
	HTMLSmuggling  bool     `json:"htmlSmuggling,omitempty"`
	CredentialForm bool     `json:"credentialForm,omitempty"`
}

var (
	reAnchorTag   = regexp.MustCompile(`(?is)<a\s+[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>`)
	reHTMLTags    = regexp.MustCompile(`<[^>]+>`)
	reFormAction  = regexp.MustCompile(`(?is)<form\s+[^>]*action\s*=\s*["']([^"']+)["']`)
	rePassInput   = regexp.MustCompile(`(?is)<input\s+[^>]*type\s*=\s*["']?password["']?`)
	reHTMLSmug    = regexp.MustCompile(`(?is)(atob\s*\(|Uint8Array|new\s+Blob\s*\(|URL\.createObjectURL|msSaveOrOpenBlob|data:application/octet-stream)`)
	reScriptTag   = regexp.MustCompile(`(?is)<script\b`)
	reDownloadAtt = regexp.MustCompile(`(?is)\bdownload\s*=\s*["'][^"']+["']`)
	reURLHostLike = regexp.MustCompile(`(?i)\b(?:https?://)?([a-z0-9\-]+(?:\.[a-z0-9\-]+)+)(?:/[^\s]*)?\b`)
)

// AnalyzeBody inspects plaintext and HTML email bodies for phishing URLs and HTML smuggling.
func AnalyzeBody(plainBody, htmlBody string, acc *shared.RiskAccumulator) BodyAnalysis {
	var res BodyAnalysis
	seenURL := make(map[string]bool)
	addURL := func(raw string) {
		raw = strings.TrimRight(strings.TrimSpace(raw), ".,;)>\"'")
		if raw == "" || seenURL[raw] {
			return
		}
		seenURL[raw] = true
		if len(res.URLs) < 30 {
			res.URLs = append(res.URLs, raw)
		}
	}

	// Plaintext URLs
	for _, u := range reGenericURL.FindAllString(plainBody, 30) {
		addURL(u)
	}

	// HTML anchors: check display-text vs href mismatch
	if htmlBody != "" {
		for _, m := range reAnchorTag.FindAllStringSubmatch(htmlBody, 50) {
			href := strings.TrimSpace(m[1])
			lowHref := strings.ToLower(href)
			if strings.HasPrefix(lowHref, "javascript:") || strings.HasPrefix(lowHref, "data:") {
				res.SuspiciousURL = appendUnique(res.SuspiciousURL, href)
				continue
			}
			if strings.HasPrefix(lowHref, "http://") || strings.HasPrefix(lowHref, "https://") {
				addURL(href)
				hrefHost := urlHost(href)
				visible := strings.TrimSpace(reHTMLTags.ReplaceAllString(m[2], ""))
				if hrefHost != "" && visible != "" {
					if dm := reURLHostLike.FindStringSubmatch(visible); len(dm) == 2 {
						visHost := strings.ToLower(dm[1])
						if strings.Contains(visHost, ".") && !sameOrgDomain(visHost, hrefHost) && !isLikelyFilename(visHost) {
							res.MismatchedURL = appendUnique(res.MismatchedURL, visHost+" -> "+hrefHost)
						}
					}
				}
			}
		}
		for _, u := range reGenericURL.FindAllString(htmlBody, 30) {
			addURL(u)
		}

		// External credential form inside email HTML
		if fm := reFormAction.FindStringSubmatch(htmlBody); len(fm) == 2 {
			action := strings.TrimSpace(fm[1])
			if strings.HasPrefix(strings.ToLower(action), "http") && rePassInput.MatchString(htmlBody) {
				res.CredentialForm = true
				addURL(action)
			}
		}

		// HTML smuggling inside HTML body
		if detectHTMLSmuggling(htmlBody) {
			res.HTMLSmuggling = true
		}
	}

	// Evaluate collected URLs
	for _, raw := range res.URLs {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if host == "" {
			continue
		}
		if u.User != nil {
			res.SuspiciousURL = appendUnique(res.SuspiciousURL, "含@混淆URL: "+raw)
		}
		if ip, err := netip.ParseAddr(host); err == nil && !ip.IsPrivate() && !ip.IsLoopback() {
			res.SuspiciousURL = appendUnique(res.SuspiciousURL, "IP直连URL: "+raw)
		}
		if strings.Contains(host, "xn--") {
			res.SuspiciousURL = appendUnique(res.SuspiciousURL, "Punycode URL: "+raw)
		}
	}

	if len(res.MismatchedURL) > 0 {
		acc.Add(40, "邮件正文超链接伪装（显示域名与实际跳转不一致: "+strings.Join(res.MismatchedURL, "; ")+")")
	}
	if len(res.SuspiciousURL) > 0 {
		score := 35
		if len(res.SuspiciousURL) >= 2 {
			score = 45
		}
		acc.Add(score, "邮件正文包含可疑链接("+strings.Join(res.SuspiciousURL[:min(len(res.SuspiciousURL), 3)], "; ")+")")
	}
	if res.CredentialForm {
		acc.Add(45, "邮件 HTML 正文内嵌密码收集表单并向外站提交")
	}
	if res.HTMLSmuggling {
		acc.Add(60, "邮件 HTML 正文检出 HTML Smuggling（JS 解码 Blob/自动下载载荷）")
	}
	return res
}

func detectHTMLSmuggling(html string) bool {
	if !reScriptTag.MatchString(html) {
		return false
	}
	hits := reHTMLSmug.FindAllString(html, -1)
	if len(hits) >= 2 {
		return true
	}
	return len(hits) >= 1 && reDownloadAtt.MatchString(html)
}

func urlHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func isLikelyFilename(s string) bool {
	low := strings.ToLower(s)
	for _, ext := range []string{".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".png", ".jpg", ".jpeg", ".gif", ".zip", ".txt", ".csv"} {
		if strings.HasSuffix(low, ext) {
			return true
		}
	}
	return false
}
