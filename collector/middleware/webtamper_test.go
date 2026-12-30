package middleware

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"guardian/collector/shared"
	"guardian/model"
)

func TestWebTamperSignals(t *testing.T) {
	const link = `<a href="https://example.invalid/offer">offer</a>`
	for _, tc := range []struct {
		name, ext, body, reason string
		score                   int
	}{
		{"nested link", ".html", `<section STYLE="display: none !important"><p>` + link + `</p></section>`, "隐藏元素", shared.RiskHighMin},
		{"visibility", ".html", `<div style="visibility:hidden">` + link + `</div>`, "隐藏元素", shared.RiskHighMin},
		{"opacity", ".html", `<div style="opacity:0.0">` + link + `</div>`, "隐藏元素", shared.RiskHighMin},
		{"indent", ".php", `<?php /* template */ ?><div style="text-indent: -9999px">` + link + `</div>`, "隐藏元素", shared.RiskHighMin},
		{"font size", ".tpl", `<div style="font-size:0px">` + link + `</div>`, "隐藏元素", shared.RiskHighMin},
		{"zero box", ".html", `<div style="height:0;width:0px">` + link + `</div>`, "隐藏元素", shared.RiskHighMin},
		{"offscreen", ".html", `<div style="position:absolute; left: -10000px">` + link + `</div>`, "隐藏元素", shared.RiskHighMin},
		{"clipped", ".html", `<div style="clip:rect(0,0,0,0)">` + link + `</div>`, "隐藏元素", shared.RiskHighMin},
		{"marquee", ".html", `<marquee height=1>` + link + `</marquee>`, "隐藏元素", shared.RiskHighMin},
		{"noscript links", ".html", `<noscript>` + link + `<a href="http://seo.invalid/">other</a></noscript>`, "多个外部链接", shared.RiskHighMin},
		{"noscript spam", ".html", `<noscript><div>&#21338;&#24425;</div></noscript>`, "垃圾内容", shared.RiskHighMin},
		{"zero iframe", ".html", `<iframe height=0 src=https://example.invalid/embed></iframe>`, "iframe", shared.RiskHighMin},
		{"tiny iframe", ".html", `<iframe style="width:1px;height:1px" src=https://example.invalid/embed></iframe>`, "iframe", shared.RiskHighMin},
		{"hidden iframe", ".html", `<div hidden><iframe src=https://example.invalid/embed></iframe></div>`, "iframe", shared.RiskHighMin},
		{"user agent cloaking", ".html", `<script>if (/BaiduSpider/i.test(navigator.userAgent)) location.href = "/other";</script>`, "爬虫劫持", shared.RiskHighMin},
		{"referrer cloaking", ".mjs", `if (document.referrer.includes("bingbot")) document.createElement("script");`, "爬虫劫持", shared.RiskHighMin},
		{"meta refresh", ".html", `<meta http-equiv="Refresh" content="0; URL = 'https://example.invalid/new'">`, "外部跳转", shared.RiskMediumMin},
		{"base64 eval", ".js", `eval ( atob ("IQ==") );`, "解码后执行", shared.RiskHighMin},
		{"legacy decoding", ".html", `<script>document.write(unescape("%21"));</script>`, "解码后执行", shared.RiskHighMin},
		{"char code write", ".html", `<script>document.write(String.fromCharCode(33));</script>`, "解码后执行", shared.RiskHighMin},
		{"decoded script tag", ".js", `document.createElement(String.fromCharCode(0x73, 99, 114, 105, 112, 116));`, "解码后执行", shared.RiskHighMin},
		{"decoded ordinary tag", ".js", `document.createElement(String.fromCharCode(100, 105, 118));`, "", 0},
		{"decoded script tag variable", ".js", `const tag=String.fromCharCode(115, 99, 114, 105, 112, 116);doc.createElement(tag);`, "解码后执行", shared.RiskHighMin},
		{"char code variable", ".js", `const payload=String.fromCharCode(33);document.write(payload);`, "解码后执行", shared.RiskHighMin},
		{"unrelated write argument", ".js", `const key=String.fromCharCode(33);document.write(template);`, "", 0},
		{"minified keyboard and DOM library", ".js", `function k(e){return e.which?String.fromCharCode(e.which):""}function n(){return document.createElement("div")}`, "", 0},
		{"character conversion and unrelated eval", ".js", `function key(e){return String.fromCharCode(e.charCode)}function option(attr){return eval(attr)}`, "", 0},
		{"raw IPv4 script", ".jspx", `<script src='http://192.0.2.1:8080/app.js'></script>`, "裸 IP", shared.RiskHighMin},
		{"raw IPv6 script", ".html", `<script src="https://[2001:db8::1]/app.js"></script>`, "裸 IP", shared.RiskHighMin},
		{"mining source", ".html", `<script src="https://minero.cc/app.js"></script>`, "网页挖矿", shared.RiskHighMin},
		{"visible link after hidden modal", ".html", `<div style="display:none"><a href="/help">Help</a></div>` + link, "", 0},
		{"visible link after implicit close", ".html", `<p hidden>Hidden paragraph<div>` + link + `</div>`, "", 0},
		{"comment and JSON data", ".html", `<!-- <div hidden>` + link + `</div> --><script type="application/json">"eval(atob("</script>`, "", 0},
		{"relative refresh", ".html", `<meta http-equiv=refresh content="0;url=/help">`, "", 0},
		{"bot detection without action", ".js", `const bot = /googlebot/i.test(navigator.userAgent); console.log(bot);`, "", 0},
		{"comparison not redirect", ".js", `if (navigator.userAgent.includes("googlebot") && location.href === "/") console.log("home");`, "", 0},
		{"empty", ".html", "", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := webTamperSignals([]byte(tc.body), tc.ext)
			if err != nil || got.score != tc.score || !strings.Contains(strings.Join(got.reasons, ";"), tc.reason) {
				t.Fatalf("signals = %+v, err = %v; want score %d and reason containing %q", got, err, tc.score, tc.reason)
			}
		})
	}
}

func TestWebTamperPublishedAnalyticsSnippets(t *testing.T) {
	const googleLoader = `<script>(function(w,d,s,l,i){w[l]=w[l]||[];w[l].push({'gtm.start':new
Date().getTime(),event:'gtm.js'});var f=d.getElementsByTagName(s)[0],
j=d.createElement(s),dl=l!='dataLayer'?'&l='+l:'';j.async=true;j.src=
'https://www.googletagmanager.com/gtm.js?id='+i+dl;f.parentNode.insertBefore(j,f);
})(window,document,'script','dataLayer','GTM-ABCDEFGH');</script>`
	const baiduLoader = `<script>
var _hmt = _hmt || [];
(function() {
  var hm = document.createElement("script");
  hm.src = "https://hm.baidu.com/hm.js?00000000000000000000000000000000";
  var s = document.getElementsByTagName("script")[0];
  s.parentNode.insertBefore(hm, s);
})();
</script>`
	const fallback = `<iframe src="%s" height="0" width="0" style="display:none;visibility:hidden"%s></iframe>`
	const standard = "https://www.googletagmanager.com/ns.html?id=GTM-ABCDEFGH"
	noscript := func(url, extra string) string {
		return "<noscript>" + fmt.Sprintf(fallback, url, extra) + "</noscript>"
	}
	for _, tc := range []struct {
		name, body string
		score      int
	}{
		{"Google loader", googleLoader, 0},
		{"Google noscript", noscript(standard, ""), 0},
		{"Baidu loader", baiduLoader, 0},
		{"Google bare host", noscript("https://googletagmanager.com/ns.html?id=GTM-XXXX", ""), 0},
		{"lookalike suffix", noscript("https://www.googletagmanager.com.evil.example/ns.html?id=GTM-XXXX", ""), shared.RiskHighMin},
		{"lookalike dash", noscript("https://evil-googletagmanager.com/ns.html?id=GTM-XXXX", ""), shared.RiskHighMin},
		{"lookalike userinfo", noscript("https://www.googletagmanager.com@evil.example/ns.html?id=GTM-XXXX", ""), shared.RiskHighMin},
		{"userinfo on exact host", noscript("https://example@www.googletagmanager.com/ns.html?id=GTM-XXXX", ""), shared.RiskHighMin},
		{"wrong path", noscript("https://www.googletagmanager.com/evil.html", ""), shared.RiskHighMin},
		{"encoded path", noscript("https://www.googletagmanager.com/%6es.html?id=GTM-XXXX", ""), shared.RiskHighMin},
		{"insecure scheme", noscript("http://www.googletagmanager.com/ns.html?id=GTM-XXXX", ""), shared.RiskHighMin},
		{"explicit port", noscript("https://www.googletagmanager.com:443/ns.html?id=GTM-XXXX", ""), shared.RiskHighMin},
		{"wrong id", noscript("https://www.googletagmanager.com/ns.html?id=OTHER", ""), shared.RiskHighMin},
		{"extra query", noscript(standard+"&amp;id=GTM-OTHER", ""), shared.RiskHighMin},
		{"srcdoc override", noscript(standard, ` srcdoc="untrusted content"`), shared.RiskHighMin},
		{"outside noscript", fmt.Sprintf(fallback, standard, ""), shared.RiskHighMin},
		{"other hidden iframe on same page", noscript(standard, "") + fmt.Sprintf(fallback, "https://other.example/embed", ""), shared.RiskHighMin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := webTamperSignals([]byte("<!doctype html><html><body>"+tc.body+"</body></html>"), ".html")
			if err != nil || got.score != tc.score ||
				(tc.score != 0 && !slices.Contains(got.reasons, "暗链：隐藏的外部 iframe")) {
				t.Fatalf("signals = %+v, err = %v; want score %d", got, err, tc.score)
			}
		})
	}
}

func TestCollectWebTamperDiscoversAndDeduplicatesRoots(t *testing.T) {
	root, site := canonicalWebTamperTempDir(t), canonicalWebTamperTempDir(t)
	child := filepath.Join(root, "nested")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(t.TempDir(), "nginx.conf")
	writeWebTamperFixture(t, conf, fmt.Sprintf("http { server { root %q; } server { root %q; } }", filepath.ToSlash(site), filepath.ToSlash(child)))
	files := map[string]string{
		filepath.Join(root, "index.HTML"):  `<div style="display:none">settings</div><noscript>Please enable JavaScript</noscript><script src="https://cdn.example.invalid/jquery.js"></script>`,
		filepath.Join(child, "style%.css"): ".modal { display: none; }",
		filepath.Join(site, "script.js"):   `document.createElement("a");`,
		filepath.Join(site, "empty.html"):  "",
	}
	var want []string
	for path, data := range files {
		writeWebTamperFixture(t, path, data)
		want = append(want, fmt.Sprintf("WEBFILE|%s|%x", shared.BaselineField.Replace(path), sha256.Sum256([]byte(data))))
	}
	writeWebTamperFixture(t, filepath.Join(root, "secret.txt"), `eval(atob("IQ=="))`)
	slices.Sort(want)
	for _, roots := range [][]string{{root, filepath.Join(root, "."), site}, {root}} {
		items, inventory := collectWebTamper(roots, []middlewareConfig{{kind: "nginx", path: conf}}, 100, model.SourceScope{}, readWebTamperFile)
		slices.Sort(inventory)
		if len(items) != 0 || !slices.Equal(inventory, want) {
			t.Fatalf("roots=%q, findings=%+v, inventory=%q, want zero findings and %q", roots, items, inventory, want)
		}
	}
}

func TestCollectWebTamperReportsFindingsAndGaps(t *testing.T) {
	root := canonicalWebTamperTempDir(t)
	missing := filepath.Join(root, "missing-root")
	unreadable := filepath.Join(root, "unreadable.js")
	writeWebTamperFixture(t, unreadable, "inaccessible")
	injection := filepath.Join(root, "index.html")
	writeWebTamperFixture(t, injection, `<script>eval(atob("IQ=="));</script>`)
	tooLarge := filepath.Join(root, "oversized.css")
	writeWebTamperFixture(t, tooLarge, strings.Repeat(" ", webTamperMaxSize+1))
	broken := filepath.Join(root, "too-deep.html")
	writeWebTamperFixture(t, broken, strings.Repeat("<div>", 520))
	tr := model.NewSourceTracker()
	items, inventory := collectWebTamper([]string{missing, root}, nil, 4, tr.Scope(model.DimPersistence, PartWebTamper), func(path string) ([]byte, error) {
		if path == unreadable {
			return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrPermission}
		}
		if path == tooLarge {
			t.Fatal("oversized file was opened")
		}
		return readWebTamperFile(path)
	})
	if len(items) != 1 || items[0].RiskLevel != model.RiskHigh || items[0].Command != injection || len(inventory) != 2 {
		t.Fatalf("findings=%+v, inventory=%q", items, inventory)
	}
	want := map[string]model.SourceState{
		missing: model.SourceNotFound, unreadable: model.SourceNoPermission,
		tooLarge: model.SourceHitLimit, broken: model.SourceUnavailable, root: model.SourceUnavailable,
	}
	for _, source := range tr.List() {
		if expected, ok := want[source.Source]; !ok || source.Status != expected {
			t.Errorf("unexpected source status: %+v", source)
		}
		delete(want, source.Source)
	}
	if len(want) != 0 {
		t.Errorf("missing source statuses: %v", want)
	}
}

func TestCollectWebTamperRootPermission(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod cannot deny directory traversal on Windows")
	}
	root := canonicalWebTamperTempDir(t)
	if err := os.Chmod(root, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(root, 0o700) })
	if _, err := os.ReadDir(root); !os.IsPermission(err) {
		t.Skip("test process can read mode-000 directories")
	}
	tr := model.NewSourceTracker()
	items, inventory := collectWebTamper([]string{root}, nil, 10, tr.Scope(model.DimPersistence, PartWebTamper), readWebTamperFile)
	status := tr.List()
	if len(items)+len(inventory) != 0 || len(status) != 1 || status[0].Status != model.SourceNoPermission {
		t.Fatalf("findings=%+v, inventory=%q, statuses=%+v", items, inventory, status)
	}
}

func TestCollectWebTamperRootFileLimit(t *testing.T) {
	first, next := canonicalWebTamperTempDir(t), canonicalWebTamperTempDir(t)
	writeWebTamperFixture(t, filepath.Join(first, "a.html"), "")
	writeWebTamperFixture(t, filepath.Join(first, "b.html"), "")
	writeWebTamperFixture(t, filepath.Join(next, "only.html"), "")
	tr := model.NewSourceTracker()
	_, inventory := collectWebTamper([]string{first, next}, nil, 1, tr.Scope(model.DimPersistence, PartWebTamper), readWebTamperFile)
	states := map[string]model.SourceState{}
	for _, source := range tr.List() {
		states[source.Source] = source.Status
	}
	if len(inventory) != 2 || states[first] != model.SourceHitLimit || states[next] != model.SourceRead {
		t.Fatalf("inventory=%q, states=%v", inventory, states)
	}
}

func canonicalWebTamperTempDir(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func writeWebTamperFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
