package middleware

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	webTamperMaxSize  = 2 << 20
	webTamperMaxFiles = 200000
)

func CollectWebTamper() ([]model.PersistenceItem, []string) {
	src := shared.SourceFor(model.DimPersistence, PartWebTamper)
	return collectWebTamper(WebRoots, defaultMiddlewareConfigs(), webTamperMaxFiles, src, readWebTamperFile)
}

func collectWebTamper(defaultRoots []string, configs []middlewareConfig, maxFiles int, src model.SourceScope, read func(string) ([]byte, error)) (findings []model.PersistenceItem, inventory []string) {
	roots := append([]string(nil), defaultRoots...)
	for _, root := range discoverMiddleware(configs, src).roots {
		roots = append(roots, root.directory)
	}
	seenRoots, seenFiles := map[string]bool{}, map[string]bool{}
	recordErr := func(path string, err error) {
		if !src.RecordFileErr(path, err, "") {
			src.Unavailable(path, err.Error())
		}
	}
	for _, root := range roots {
		abs, err := filepath.Abs(root)
		if err != nil {
			recordErr(root, err)
			continue
		}
		if seenRoots[shared.PathKey(abs)] {
			continue
		}
		seenRoots[shared.PathKey(abs)] = true
		path, err := filepath.EvalSymlinks(abs)
		if err != nil {
			recordErr(abs, err)
			continue
		}
		if shared.PathKey(path) != shared.PathKey(abs) && seenRoots[shared.PathKey(path)] {
			continue
		}
		seenRoots[shared.PathKey(path)] = true
		info, err := os.Stat(path)
		if err != nil {
			recordErr(path, err)
			continue
		}
		if !info.IsDir() {
			src.NotFound(path, "不是站点目录")
			continue
		}
		count, inspected, incomplete := 0, 0, 0
		rootFailed, capped := false, false
		walkErr := filepath.WalkDir(path, func(file string, entry fs.DirEntry, err error) error {
			if err != nil {
				rootFailed = rootFailed || file == path
				incomplete++
				recordErr(file, err)
				return nil
			}
			if entry.IsDir() {
				return nil
			}
			if count >= maxFiles {
				capped = true
				return fs.SkipAll
			}
			count++
			ext := strings.ToLower(filepath.Ext(file))
			key := shared.PathKey(file)
			if !entry.Type().IsRegular() || !webTamperExtension(ext) || seenFiles[key] {
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				incomplete++
				recordErr(file, err)
				return nil
			}
			if info.Size() > webTamperMaxSize {
				src.HitLimit(file, 0, "文件超过 2 MiB 扫描上限")
				return nil
			}
			data, err := read(file)
			if err != nil {
				incomplete++
				recordErr(file, err)
				return nil
			}
			if len(data) > webTamperMaxSize {
				src.HitLimit(file, 0, "文件超过 2 MiB 扫描上限")
				return nil
			}
			seenFiles[key] = true
			inspected++
			inventory = append(inventory, fmt.Sprintf("WEBFILE|%s|%x", shared.BaselineField.Replace(file), sha256.Sum256(data)))
			signals, err := webTamperSignals(data, ext)
			if err != nil {
				incomplete++
				src.Unavailable(file, "无法解析页面: "+err.Error())
			}
			if signals.score != 0 {
				item := model.PersistenceItem{
					Category: PartWebTamper, Name: filepath.Base(file), Command: file, Location: filepath.Dir(file),
					RiskLevel: shared.LevelFromScore(signals.score), RiskScore: signals.score, RiskReasons: signals.reasons,
					ModUnix: info.ModTime().Unix(),
				}
				findings = append(findings, item)
			}
			return nil
		})
		switch {
		case capped:
			src.HitLimit(path, count, fmt.Sprintf("站点文件数已达上限 %d", maxFiles))
		case walkErr != nil:
			recordErr(path, walkErr)
		case rootFailed:
		case incomplete > 0:
			src.Unavailable(path, fmt.Sprintf("有 %d 个子路径未能完整扫描", incomplete))
		default:
			src.Read(path, inspected, "已扫描站点网页和静态文件")
		}
	}
	return
}

func readWebTamperFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, webTamperMaxSize+1))
}

func webTamperExtension(ext string) bool {
	switch ext {
	case ".html", ".htm", ".xhtml", ".shtml", ".shtm", ".js", ".mjs", ".css", ".svg", ".xml",
		".php", ".jsp", ".jspx", ".asp", ".aspx", ".tpl", ".twig", ".ftl", ".vm", ".ejs", ".hbs", ".vue":
		return true
	}
	return false
}

type webSignals struct {
	score   int
	reasons []string
}

func (s *webSignals) add(score int, reason string) {
	s.score = max(s.score, score)
	for _, current := range s.reasons {
		if current == reason {
			return
		}
	}
	s.reasons = append(s.reasons, reason)
}

func webTamperSignals(data []byte, ext string) (signals webSignals, err error) {
	switch ext {
	case ".js", ".mjs":
		signals.checkScript(string(data))
	case ".css":
	default:
		doc, err := html.Parse(bytes.NewReader(data))
		if err != nil {
			return signals, err
		}
		err = signals.checkPage(doc, false, nil)
		return signals, err
	}
	return
}

var (
	webBot          = regexp.MustCompile("(?i)\\b(baiduspider|googlebot|sogou|360spider|bytespider|bingbot|yisouspider)\\b")
	webClientCheck  = regexp.MustCompile("(?i)\\b(navigator\\s*\\.\\s*userAgent|document\\s*\\.\\s*referrer)\\b")
	webRedirect     = regexp.MustCompile("(?i)\\b(location\\s*\\.\\s*href\\s*=[^=]|location\\s*\\.\\s*replace\\s*\\(|window\\s*\\.\\s*open\\s*\\()")
	webDOMSink      = regexp.MustCompile("(?i)\\b(document\\s*\\.\\s*write(?:ln)?\\s*\\(|createElement\\s*\\()")
	webObfuscated   = regexp.MustCompile("(?i)\\b(?:(?:eval|Function|document\\s*\\.\\s*write(?:ln)?)\\s*\\(\\s*(?:atob|unescape|decodeURIComponent))\\s*\\(")
	webCharCodeSink = regexp.MustCompile("(?i)\\b(?:eval|Function|document\\s*\\.\\s*write(?:ln)?)\\s*\\(\\s*String\\s*\\.\\s*fromCharCode\\s*\\(")
	webCharCodeTag  = regexp.MustCompile("(?i)\\bcreateElement\\s*\\(\\s*String\\s*\\.\\s*fromCharCode\\s*\\(([0-9a-fx,\\s]+)\\)\\s*[,)]")
	webCharCodeVar  = regexp.MustCompile("(?i)\\b(?:const|let|var)\\s+([a-z_$][\\w$]*)\\s*=\\s*String\\s*\\.\\s*fromCharCode\\s*\\(([^;\\r\\n]*?)\\)\\s*;\\s*(?:(?:eval|Function|document\\s*\\.\\s*write(?:ln)?)|(?:[a-z_$][\\w$]*\\s*\\.\\s*)?(createElement))\\s*\\(\\s*([a-z_$][\\w$]*)\\s*[,)]")
	webMiner        = regexp.MustCompile("(?i)\\b(coinhive|cryptonight|webminepool|minero\\.cc)\\b")
	webNoscriptSpam = regexp.MustCompile("博彩|赌球|赌博|赌场|六合彩|百家乐|สล็อตออนไลน์|(?i)\\b(?:online casino|sports betting|seo backlinks)\\b")
	webRefreshURL   = regexp.MustCompile("(?i)^\\s*url\\s*=\\s*(.*)$")
	webGTMQuery     = regexp.MustCompile("^id=GTM-[A-Z0-9]+$")
)

func (s *webSignals) checkScript(js string) {
	domSink := webDOMSink.MatchString(js)
	if webBot.MatchString(js) && webClientCheck.MatchString(js) && (domSink || webRedirect.MatchString(js)) {
		s.add(shared.RiskHighMin, "爬虫劫持：检测搜索引擎来源并跳转或注入页面")
	}
	if webObfuscated.MatchString(js) || webCharCodeSink.MatchString(js) || webUsesDecodedCharCode(js) {
		s.add(shared.RiskHighMin, "脚本注入：解码后执行或写入页面")
	}
	if webMiner.MatchString(js) {
		s.add(shared.RiskHighMin, "脚本注入：已知网页挖矿特征")
	}
}

func webUsesDecodedCharCode(js string) bool {
	for _, match := range webCharCodeTag.FindAllStringSubmatch(js, -1) {
		if webIsScriptTag(match[1]) {
			return true
		}
	}
	for _, match := range webCharCodeVar.FindAllStringSubmatch(js, -1) {
		if match[1] == match[4] && (match[3] == "" || webIsScriptTag(match[2])) {
			return true
		}
	}
	return false
}

func webIsScriptTag(codes string) bool {
	const tag = "script"
	index := 0
	for code := range strings.SplitSeq(codes, ",") {
		if index == len(tag) {
			return false
		}
		value, err := strconv.ParseUint(strings.TrimSpace(code), 0, 8)
		if err != nil || (value != uint64(tag[index]) && value != uint64(tag[index]-'a'+'A')) {
			return false
		}
		index++
	}
	return index == len(tag)
}

func (s *webSignals) checkPage(n *html.Node, hidden bool, noscript *int) error {
	if n.Type == html.ElementNode {
		style := webInlineStyle(webAttr(n, "style"))
		hidden = hidden || webHidden(n, style)
		switch n.Data {
		case "a":
			if webHTTPURL(webAttr(n, "href")) != nil {
				if hidden {
					s.add(shared.RiskHighMin, "暗链：隐藏元素中的外部链接")
				}
				if noscript != nil {
					(*noscript)++
				}
			}
		case "noscript":
			if noscript == nil {
				return s.checkNoscript(n, hidden)
			}
		case "iframe":
			width, hasWidth := webPixels(webDimension(n, style, "width"))
			height, hasHeight := webPixels(webDimension(n, style, "height"))
			tiny := hasWidth && width == 0 || hasHeight && height == 0 ||
				hasWidth && hasHeight && width > 0 && width <= 1 && height > 0 && height <= 1
			if hidden || tiny {
				if target := webHTTPURL(webAttr(n, "src")); target != nil && !(noscript != nil && webGTMFallback(n, target)) {
					s.add(shared.RiskHighMin, "暗链：隐藏的外部 iframe")
				}
			}
		case "meta":
			if strings.EqualFold(strings.TrimSpace(webAttr(n, "http-equiv")), "refresh") {
				_, target, _ := strings.Cut(webAttr(n, "content"), ";")
				if match := webRefreshURL.FindStringSubmatch(target); match != nil && webHTTPURL(strings.Trim(match[1], " \t\r\n\"'")) != nil {
					s.add(shared.RiskMediumMin, "外部跳转：页面通过 meta refresh 重定向")
				}
			}
		case "script":
			if target := webHTTPURL(webAttr(n, "src")); target != nil {
				if _, err := netip.ParseAddr(target.Hostname()); err == nil {
					s.add(shared.RiskHighMin, "脚本注入：从裸 IP 加载外部脚本")
				}
				if webMiner.MatchString(target.Host + target.Path) {
					s.add(shared.RiskHighMin, "脚本注入：已知网页挖矿特征")
				}
			}
			mime, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(webAttr(n, "type"))), ";")
			switch strings.TrimSpace(mime) {
			case "", "module", "text/javascript", "application/javascript", "text/ecmascript", "application/ecmascript":
				for child := n.FirstChild; child != nil; child = child.NextSibling {
					if child.Type == html.TextNode {
						s.checkScript(child.Data)
					}
				}
			}
			return nil
		}
	} else if n.Type == html.TextNode && noscript != nil && webNoscriptSpam.MatchString(n.Data) {
		s.add(shared.RiskHighMin, "暗链：noscript 包含博彩或 SEO 垃圾内容")
	}
	for child := n.FirstChild; child != nil; child = child.NextSibling {
		if err := s.checkPage(child, hidden, noscript); err != nil {
			return err
		}
	}
	return nil
}

func (s *webSignals) checkNoscript(n *html.Node, hidden bool) error {
	if n.FirstChild == nil {
		return nil
	}
	context := &html.Node{Type: html.ElementNode, Data: "div", DataAtom: atom.Div}
	nodes, err := html.ParseFragmentWithOptions(strings.NewReader(n.FirstChild.Data), context, html.ParseOptionEnableScripting(false))
	if err != nil {
		return err
	}
	var fallbackLinks int
	for _, child := range nodes {
		if err := s.checkPage(child, hidden, &fallbackLinks); err != nil {
			return err
		}
	}
	if fallbackLinks >= 2 {
		s.add(shared.RiskHighMin, "暗链：noscript 包含多个外部链接")
	}
	return nil
}

func webAttr(n *html.Node, key string) string {
	for _, attr := range n.Attr {
		if attr.Key == key {
			return attr.Val
		}
	}
	return ""
}

func webHTTPURL(value string) *url.URL {
	target, err := url.Parse(strings.TrimSpace(value))
	if err == nil && (target.Scheme == "http" || target.Scheme == "https") && target.Hostname() != "" {
		return target
	}
	return nil
}

func webGTMFallback(n *html.Node, target *url.URL) bool {
	for _, attr := range n.Attr {
		if attr.Key == "srcdoc" {
			return false
		}
	}
	return target.Scheme == "https" && target.User == nil &&
		(target.Host == "www.googletagmanager.com" || target.Host == "googletagmanager.com") &&
		target.EscapedPath() == "/ns.html" && target.Fragment == "" && webGTMQuery.MatchString(target.RawQuery)
}

func webPixels(value string) (float64, bool) {
	v, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(value), "px"), 64)
	return v, err == nil
}

func webDimension(n *html.Node, style map[string]string, key string) string {
	if v, ok := style[key]; ok {
		return v
	}
	return webAttr(n, key)
}

func webInlineStyle(style string) map[string]string {
	if style == "" {
		return nil
	}
	props := make(map[string]string)
	for decl := range strings.SplitSeq(strings.ToLower(style), ";") {
		if key, value, ok := strings.Cut(decl, ":"); ok {
			value, _, _ = strings.Cut(value, "!")
			props[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return props
}

func webHidden(n *html.Node, props map[string]string) bool {
	for _, attr := range n.Attr {
		if attr.Key == "hidden" {
			return true
		}
	}
	if n.Data == "marquee" {
		if h, ok := webPixels(webAttr(n, "height")); ok && h >= 0 && h <= 1 {
			return true
		}
	}
	isZero := func(key string) bool {
		v, ok := webPixels(props[key])
		return ok && v == 0
	}
	if props["display"] == "none" || props["visibility"] == "hidden" || isZero("opacity") ||
		isZero("font-size") || (isZero("width") && isZero("height")) || strings.HasPrefix(props["clip"], "rect(0") {
		return true
	}
	for _, prop := range []string{"left", "top", "text-indent"} {
		if v, ok := webPixels(props[prop]); ok && v <= -9999 {
			return true
		}
	}
	return false
}
