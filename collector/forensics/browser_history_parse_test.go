package forensics

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func TestUOSChromiumProfiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("UOS profile paths are Unix-specific")
	}
	home := t.TempDir()
	if got := chromiumRootsIn(home); len(got) != 0 {
		t.Fatalf("empty home yielded roots: %+v", got)
	}
	for _, name := range []string{"uosbrowser", "browser"} {
		root := filepath.Join(home, ".config", name)
		dir := filepath.Join(root, "Default")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(dir, "History"), 0700); err != nil {
			t.Fatal(err)
		}
		if got := chromiumProfilesIn(root, "统信浏览器", "uos"); len(got) != 0 {
			t.Fatalf("a History directory yielded profiles: %+v", got)
		}
		dir = filepath.Join(root, "Profile 1")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "History"), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	roots := chromiumRootsIn(home)
	if len(roots) != 2 {
		t.Fatalf("got roots %+v, want both UOS paths", roots)
	}
	for _, root := range roots {
		got := chromiumProfilesIn(root.root, root.browser, "uos")
		if len(got) != 1 || got[0].Browser != "统信浏览器" || got[0].Profile != "Profile 1" {
			t.Fatalf("root %+v yielded profiles %+v", root, got)
		}
	}
}

// 浏览器历史与下载记录判定的测试。
//
// 端到端那两个用例跑的是 testdata 里的真库（生成脚本见 gen_browser_fixtures.py），
// 从 SQLite 字节一路走到评分结论。这样接的理由是：这条链上最容易断的不是判定逻辑，
// 而是取值——列名写错、id 关联不上、时间戳换算差一个量级，这些都不报错，只让
// 判定拿到空字符串，然后安静地返回 0 分。单测判定函数本身是测不出这类断裂的。
//
// 另一半用例专门盯「不该报的没报」：一台正常机器上有几百条浏览记录和几十条下载，
// 这个维度的成败不在于能不能标出恶意的那条，而在于其余的是不是全都保持沉默。

func chromeFixtureProfile(t *testing.T) (*sqliteDB, browserProfile) {
	t.Helper()
	p := browserProfile{
		Browser: "Chrome", Profile: "Default", OSUser: "zhangsan",
		DBPath: filepath.Join("testdata", "chrome_history.db"),
	}
	db, err := openSQLite(p.DBPath)
	if err != nil {
		t.Fatalf("打开 Chrome fixture 失败: %v", err)
	}
	return db, p
}

func firefoxFixtureProfile(t *testing.T) (*sqliteDB, browserProfile) {
	t.Helper()
	p := browserProfile{
		Browser: "Firefox", Profile: "abcd.default-release", OSUser: "zhangsan",
		DBPath: filepath.Join("testdata", "firefox_places.db"), Firefox: true,
	}
	db, err := openSQLite(p.DBPath)
	if err != nil {
		t.Fatalf("打开 Firefox fixture 失败: %v", err)
	}
	return db, p
}

// TestChromeDownloadsJoinSourceURL 下载记录必须带上真正的下载地址。
//
// 这是整条链上最脆的一环：来源 URL 在 downloads_url_chains 里，靠 downloads.id 关联，
// 而 downloads.id 是 INTEGER PRIMARY KEY（rowid 别名，记录体里存 NULL）。解析器少做
// 一步回填，这里读到的 id 就全是 0，关联结果全空——报告里的每条下载都只剩落地路径，
// 「文件是从哪个 IP 拉下来的」这个最关键的信息静默消失，而结果看上去完全正常。
func TestChromeDownloadsJoinSourceURL(t *testing.T) {
	db, p := chromeFixtureProfile(t)
	dls := chromeDownloads(db, p)
	if len(dls) != 5 {
		t.Fatalf("下载记录数 = %d, want 5", len(dls))
	}
	want := map[string]string{
		`C:\Users\zhangsan\Downloads\ChromeSetup.exe`: "https://dl.google.com/chrome/ChromeSetup.exe",
		`C:\Users\zhangsan\Downloads\mimikatz.exe`:    "http://45.61.136.11/tools/mimikatz.exe",
		`C:\inetpub\wwwroot\upload\cmd.aspx`:          "http://45.61.136.11/cmd.aspx",
		`C:\Users\zhangsan\Downloads\发票明细.pdf.exe`:    "https://cdn.example.org/attach/发票明细.pdf.exe",
		`C:\Users\zhangsan\Documents\年度报表.xlsx`:       "https://oa.example.com/export/年度报表.xlsx",
	}
	for _, d := range dls {
		w, ok := want[d.TargetPath]
		if !ok {
			t.Errorf("多出一条下载记录: %s", d.TargetPath)
			continue
		}
		if d.SourceURL != w {
			t.Errorf("%s 的来源 URL = %q, want %q", d.TargetPath, d.SourceURL, w)
		}
		delete(want, d.TargetPath)
	}
	for k := range want {
		t.Errorf("缺少下载记录: %s", k)
	}

	// 时间戳换算：Chrome 存的是 1601 纪元的微秒数，差一个量级就会得到
	// 1601 年或 5 万年后。fixture 里第一条固定在 2026-03-14 09:30:00 UTC。
	for _, d := range dls {
		if strings.HasSuffix(d.TargetPath, "ChromeSetup.exe") {
			if got := d.Started.UTC().Format("2006-01-02 15:04:05"); got != "2026-03-14 09:30:00" {
				t.Errorf("下载时间换算错误 = %s, want 2026-03-14 09:30:00", got)
			}
		}
	}
}

// TestChromeDownloadVerdicts 五条下载记录里，两条正常的必须一分不给。
func TestChromeDownloadVerdicts(t *testing.T) {
	db, p := chromeFixtureProfile(t)
	dls := chromeDownloads(db, p)

	type check struct {
		wantScore0 bool
		wantHigh   bool
		wantReason string // 必须出现在某条 reason 里的子串
	}
	cases := map[string]check{
		// 官方站点、Downloads 目录、正常后缀——这类占正常机器的绝大多数，
		// 一旦它们开始报分，整个维度就没人看了。
		`ChromeSetup.exe`: {wantScore0: true},
		`年度报表.xlsx`:       {wantScore0: true},
		`mimikatz.exe`:    {wantHigh: true, wantReason: "mimikatz"},
		`cmd.aspx`:        {wantHigh: true, wantReason: "Web 站点目录"},
		`发票明细.pdf.exe`:    {wantHigh: true, wantReason: "双扩展名伪装"},
	}
	for _, d := range dls {
		base := filepath.Base(strings.ReplaceAll(d.TargetPath, `\`, "/"))
		c, ok := cases[base]
		if !ok {
			t.Errorf("未覆盖的下载记录: %s", base)
			continue
		}
		score, reasons := downloadVerdict(d)
		switch {
		case c.wantScore0 && score != 0:
			t.Errorf("%s 是正常下载，却给了 %d 分：%v", base, score, reasons)
		case c.wantHigh && shared.LevelFromScore(score) != model.RiskHigh:
			t.Errorf("%s 应判为 high，实际 %d 分（%s）：%v",
				base, score, shared.LevelFromScore(score), reasons)
		}
		if c.wantReason != "" && !reasonContains(reasons, c.wantReason) {
			t.Errorf("%s 的理由里没有 %q：%v", base, c.wantReason, reasons)
		}
		delete(cases, base)
	}
	if len(cases) > 0 {
		t.Errorf("有下载记录没被解析出来: %v", cases)
	}
}

// TestChromeVisitVerdicts 419 条访问记录里只有 2 条该上报。
//
// 数量本身就是断言：剩下 417 条是百度、GitHub 和几百条新闻页，它们必须全部静默。
// 「能标出恶意的那条」和「其余的全不吭声」是两个独立的性质，后者更难，也更决定
// 这个维度会不会被使用者直接关掉。
func TestChromeVisitVerdicts(t *testing.T) {
	db, p := chromeFixtureProfile(t)
	vs := chromeVisits(db, p)
	if len(vs) != 419 {
		t.Fatalf("访问记录数 = %d, want 419", len(vs))
	}

	hits := map[string][]string{}
	for _, v := range vs {
		score, reasons := visitVerdict(v)
		if score == 0 {
			continue
		}
		hits[v.URL] = reasons
		// 访问记录一律不得进 high：访问一个 URL 不等于做了什么，
		// 而 high 那一栏要留给 Webshell 落地、影子账号这类直接证据。
		if shared.LevelFromScore(score) == model.RiskHigh {
			t.Errorf("访问记录 %s 判成了 high（%d 分），历史访问不应占用高危位", v.URL, score)
		}
	}
	if len(hits) != 2 {
		t.Fatalf("命中的访问记录 = %d 条, want 2：%v", len(hits), hits)
	}
	if r, ok := hits["http://192.168.31.77:8888/shell.jsp"]; !ok {
		t.Error("没有命中 Webshell 路径的访问记录")
	} else if !reasonContains(r, "Webshell") {
		t.Errorf("Webshell 访问记录的理由不对: %v", r)
	}
	if r, ok := hits["file:///C:/Windows/System32/config/SAM"]; !ok {
		t.Error("没有命中 file:// 打开本地凭据文件的访问记录")
	} else if !reasonContains(r, "凭据") {
		t.Errorf("凭据文件访问记录的理由不对: %v", r)
	}
}

// TestFirefoxDownloadsFromAnnotations Firefox 的下载记录要从三张表拼出来。
//
// Firefox 没有 downloads 表：下载是 moz_places 里的一条访问，加一条 moz_annos 注解
// 指出落地位置，而注解的属性名还在第三张表 moz_anno_attributes 里。任何一张表接错，
// 结果都是「这个配置文件没有下载记录」——和真的没下载过长得一模一样。
func TestFirefoxDownloadsFromAnnotations(t *testing.T) {
	db, p := firefoxFixtureProfile(t)
	dls := firefoxDownloads(db, p)
	if len(dls) != 1 {
		t.Fatalf("下载记录数 = %d, want 1（另一条注解是 downloads/metaData，不是落地路径）", len(dls))
	}
	d := dls[0]
	if d.TargetPath != "/home/zhangsan/Downloads/frpc.zip" {
		t.Errorf("落地路径 = %q, want /home/zhangsan/Downloads/frpc.zip", d.TargetPath)
	}
	if d.SourceURL != "https://cdn.example.org/tools/frpc.zip" {
		t.Errorf("来源 URL = %q，place_id 关联失败", d.SourceURL)
	}
	if got := d.Started.UTC().Format("2006-01-02 15:04:05"); got != "2026-03-14 09:32:01" {
		t.Errorf("下载时间 = %s, want 2026-03-14 09:32:01", got)
	}
	// 判 medium 而不是 high：这是一个**压缩包**叫 frpc.zip，能确认的只有文件名，
	// 内容要解开才知道。实机上同形态的样本是一份叫「CobaltStrike…告警日志.zip」的
	// 安全设备导出报告——名字里带工具名的压缩包，相当一部分不是那个工具本身。
	// 换成 frpc.exe 才走 75 分那一档，由 TestDownloadTriggerLayer 覆盖。
	score, reasons := downloadVerdict(d)
	if shared.LevelFromScore(score) != model.RiskMedium {
		t.Errorf("下载 frpc.zip 应判 medium（名称提及、内容待确认），实际 %d 分：%v", score, reasons)
	}
	if !reasonContains(reasons, "frpc") {
		t.Errorf("理由里没提到 frpc: %v", reasons)
	}
	if !reasonContains(reasons, "人工确认") {
		t.Errorf("压缩包档的理由必须说明需要人工确认内容: %v", reasons)
	}
}

// TestFirefoxVisitVerdicts 299 条访问记录里只有 2 条该上报。
func TestFirefoxVisitVerdicts(t *testing.T) {
	db, p := firefoxFixtureProfile(t)
	vs := firefoxVisits(db, p)
	if len(vs) != 299 {
		t.Fatalf("访问记录数 = %d, want 299", len(vs))
	}
	hits := map[string][]string{}
	for _, v := range vs {
		if score, reasons := visitVerdict(v); score > 0 {
			hits[v.URL] = reasons
			if shared.LevelFromScore(score) == model.RiskHigh {
				t.Errorf("访问记录 %s 判成了 high（%d 分）", truncURL(v.URL), score)
			}
		}
	}
	if len(hits) != 2 {
		t.Fatalf("命中的访问记录 = %d 条, want 2：%v", len(hits), hits)
	}
	if r, ok := hits["http://10.0.0.5:7001/console/login/LoginForm.jsp"]; !ok {
		t.Error("没有命中内网中间件管理后台的访问记录")
	} else if !reasonContains(r, "内网主机") {
		t.Errorf("内网踩点记录的理由不对: %v", r)
	}
	if _, ok := hits["https://cdn.example.org/tools/frpc.zip"]; !ok {
		t.Error("没有命中指向攻击工具的访问记录")
	}
}

// TestBrowserWeightsCannotTriggerAlone 加权项不得独立触发上报。
//
// 这是 4104 那两次实机误报换来的规矩，在这里同样成立：深夜下载、没有发起页面
// 这两件事在正常记录上到处都是——挂机下载、从收藏夹点开、浏览器重启后续传，
// 都会让它们为真。一个在正常样本上普遍成立的信号不携带任何区分恶意的信息，
// 让它能独立触发，等于把这个维度变成噪声发生器。
func TestBrowserWeightsCannotTriggerAlone(t *testing.T) {
	night := time.Date(2026, 3, 14, 3, 20, 0, 0, time.Local)

	// 凌晨三点下载一个正常安装包，没有发起页面：两个加权项同时成立。
	d := browserDownload{
		Browser: "Chrome", OSUser: "zhangsan",
		TargetPath: `C:\Users\zhangsan\Downloads\setup.exe`,
		SourceURL:  "https://dl.example.com/setup.exe",
		Started:    night,
	}
	if score, reasons := downloadVerdict(d); score != 0 {
		t.Errorf("仅命中加权项的下载被上报了（%d 分）：%v", score, reasons)
	}

	// 历史访问侧同理：深夜 + 手工键入地址，两个加权项都成立。
	v := browserVisit{
		Browser: "Chrome", OSUser: "zhangsan",
		URL: "https://www.zhihu.com/question/12345", Visits: 3, Typed: 3, Last: night,
	}
	if score, reasons := visitVerdict(v); score != 0 {
		t.Errorf("仅命中加权项的访问被上报了（%d 分）：%v", score, reasons)
	}
}

// TestChromeDangerCannotTriggerAlone 浏览器自己的危险标记不得独立触发上报。
//
// 这条断言是实机数据推翻上一版换来的：danger_type 原先在触发层拿 35 分，结果
// 一台正常机器 1032 条下载里 328 条带标记——Chrome 的判据是声誉加启发式，对小众
// 国产软件、自编译工具、无签名安装包一律标记，标记率超过三成。标记率这么高的信号
// 不携带任何区分恶意的信息，让它独立触发，等于把「下载过无签名 exe 的机器」整片
// 报出来，真正的证据反倒被这几百条挤出上报上限。
//
// 降到加权层后仍然要保证它有用：别的判据成立时它必须能加上去，见下半段。
func TestChromeDangerCannotTriggerAlone(t *testing.T) {
	// 最重的那一档（Chrome 拦了、用户点了「仍要保留」）配上两个加权项全中，
	// 仍然必须一分不给——加权层没有触发资格，凑得再多也一样。
	d := browserDownload{
		Browser:    "Chrome",
		TargetPath: `C:\Users\zhangsan\Downloads\某国产工具.exe`,
		SourceURL:  "https://www.example.com/download/tool.exe",
		Danger:     chromeDangerUserValidated,
		Started:    time.Date(2026, 3, 14, 2, 0, 0, 0, time.Local),
	}
	if score, reasons := downloadVerdict(d); score != 0 {
		t.Errorf("仅凭浏览器危险标记就上报了（%d 分）：%v", score, reasons)
	}

	// 触发层已经成立时，标记必须能加权上去，否则这个字段等于白采。
	base := browserDownload{
		TargetPath: `C:\Users\zs\Downloads\a.exe`,
		SourceURL:  "http://45.61.136.11/a.exe",
		TabURL:     "http://45.61.136.11/",
	}
	plain, _ := downloadVerdict(base)
	marked := base
	marked.Danger = 4
	withDanger, reasons := downloadVerdict(marked)
	if withDanger <= plain {
		t.Errorf("触发层成立时浏览器标记没有加权：%d → %d", plain, withDanger)
	}
	if !reasonContains(reasons, "非本工具结论") {
		t.Errorf("理由里必须写明这是浏览器的判定而非本工具结论：%v", reasons)
	}
	// 「仍要保留」比普通标记多一级：它多证明了「有人主动越过了这个警告」。
	validated := base
	validated.Danger = chromeDangerUserValidated
	if v, _ := downloadVerdict(validated); v <= withDanger {
		t.Errorf("用户手动保留档没有比普通标记档更重：%d vs %d", v, withDanger)
	}
}

// TestMatchDomainBoundary 域名匹配必须落在域名边界上。
//
// 实机验证抓到的真误报：kimi-img.moonshot.cn 被判成「下载自短链服务 t.cn」——
// "moonsho[t.cn]" 里确实有这三个字符。表里 t.cn / is.gd / file.io 这类极短域名，
// 纯子串匹配会被任何包含它们的长域名吞掉，而这种错不报错也不崩溃，只是把一条
// 正常下载摆进 high。
func TestMatchDomainBoundary(t *testing.T) {
	cases := []struct {
		host string
		want string // 空串表示必须不命中
	}{
		{"kimi-img.moonshot.cn", ""},    // 实机误报原型：moonsho|t.cn
		{"chris.gdal.example.com", ""},  // is.gd 的同类
		{"profile.iotdemo.net", ""},     // file.io 的同类
		{"nott.cn", ""},                 // 只差一个字母的邻居域
		{"t.cn.evil.com", ""},           // 把短链域名放在左边冒充
		{"t.cn", "t.cn"},                // 域名本身
		{"weibo.t.cn", "t.cn"},          // 真正的子域
		{"T.CN", "t.cn"},                // 大小写
		{"transfer.sh.", "transfer.sh"}, // 带根点，DNS 结果里会出现
		{"", ""},
	}
	for _, c := range cases {
		got, ok := shared.MatchDomain(c.host, browserAnonHosts)
		if c.want == "" && ok {
			t.Errorf("matchDomain(%q) 误命中 %q", c.host, got)
		}
		if c.want != "" && got != c.want {
			t.Errorf("matchDomain(%q) = %q, want %q", c.host, got, c.want)
		}
	}
}

// TestMatchAttackToolBoundary 工具名匹配必须落在词首。
//
// 也是实机验证抓到的：卖账号的商品页 /products/sevengrok-super-account 被判成
// 「访问已知攻击工具 ngrok」。表里 ngrok、mimi、beacon 这些短词做纯子串匹配时，
// 会被任何包含它们的长单词吞掉。只卡词首不卡词尾，是因为工具名后面接版本号和
// 后缀是常态。
func TestMatchAttackToolBoundary(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"sevengrok-super-account", ""}, // 实机误报原型
		{"gobeacon", ""},
		{"animimic.dll", ""}, // mimi 被 animimic 吞掉
		{"psexec64.exe", "psexec"},
		{"frpc_0.52_windows_amd64.zip", "frpc"},
		{"mimikatz.exe", "mimikatz"},
		{"/tools/ngrok", "ngrok"},   // 路径分隔符算词首
		{"my-mimikatz", "mimikatz"}, // 连字符算词首
		{"MIMIKATZ.EXE", "mimikatz"},
		{"setup.exe", ""},
	}
	for _, c := range cases {
		if got := MatchAttackTool(c.in); got != c.want {
			t.Errorf("matchAttackTool(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestDownloadTriggerLayer 逐条验证触发层判据，确认它们各自都能独立成立。
func TestDownloadTriggerLayer(t *testing.T) {
	cases := []struct {
		name   string
		d      browserDownload
		reason string
	}{
		{"自启目录", browserDownload{
			TargetPath: `C:\Users\zs\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.exe`,
			SourceURL:  "https://x.example.com/a.exe"}, "自启"},
		{"Linux自启目录", browserDownload{
			TargetPath: "/home/zs/.config/autostart/a.sh",
			SourceURL:  "https://x.example.com/a.sh"}, "自启"},
		{"系统目录", browserDownload{
			TargetPath: `C:\Windows\System32\svch0st.exe`,
			SourceURL:  "https://x.example.com/a.exe"}, "系统目录"},
		{"公网裸IP", browserDownload{
			TargetPath: `C:\Users\zs\Downloads\a.exe`,
			SourceURL:  "http://45.61.136.11/a.exe"}, "公网裸 IP"},
		{"匿名分享站", browserDownload{
			TargetPath: `C:\Users\zs\Downloads\a.zip`,
			SourceURL:  "https://transfer.sh/abc/a.zip"}, "匿名分享"},
		{"RTLO伪装", browserDownload{
			TargetPath: "C:\\Users\\zs\\Downloads\\invoice‮fdp.exe",
			SourceURL:  "https://mail.example.com/att"}, "从右到左"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			score, reasons := downloadVerdict(c.d)
			if score == 0 {
				t.Fatalf("触发层判据没生效：%+v", c.d)
			}
			if !reasonContains(reasons, c.reason) {
				t.Errorf("理由里没有 %q：%v", c.reason, reasons)
			}
		})
	}
}

// TestDownloadNormalCasesSilent 正常下载必须一分不给。
//
// 这几条挑的都是「长得有点像但确实正常」的形态：内网分发服务器的裸 IP、
// 版本号里带点的安装包、国内网盘。它们是这个维度最可能翻车的地方。
func TestDownloadNormalCasesSilent(t *testing.T) {
	cases := []struct {
		name string
		d    browserDownload
	}{
		{"内网分发服务器的裸IP", browserDownload{
			TargetPath: `C:\Users\zs\Downloads\OfficeSetup.exe`,
			SourceURL:  "http://192.168.1.30/soft/OfficeSetup.exe",
			TabURL:     "http://192.168.1.30/soft/"}},
		{"版本号里带点的安装包", browserDownload{
			TargetPath: `C:\Users\zs\Downloads\node-v22.11.0-x64.msi`,
			SourceURL:  "https://nodejs.org/dist/v22.11.0/node-v22.11.0-x64.msi",
			TabURL:     "https://nodejs.org/en/download"}},
		{"国内网盘下的压缩包", browserDownload{
			TargetPath: `C:\Users\zs\Downloads\资料.zip`,
			SourceURL:  "https://pan.baidu.com/file/xxxx",
			TabURL:     "https://pan.baidu.com/disk/home"}},
		{"Web目录下的图片", browserDownload{
			TargetPath: `C:\inetpub\wwwroot\images\banner.png`,
			SourceURL:  "https://oa.example.com/banner.png",
			TabURL:     "https://oa.example.com/"}},
		{"回环地址导出的报表", browserDownload{
			TargetPath: `C:\Users\zs\Downloads\report.xlsx`,
			SourceURL:  "http://127.0.0.1:8080/export",
			TabURL:     "http://127.0.0.1:8080/"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if score, reasons := downloadVerdict(c.d); score != 0 {
				t.Errorf("正常下载被判了 %d 分：%v", score, reasons)
			}
		})
	}
}

func TestSplitDoubleExtension(t *testing.T) {
	cases := []struct {
		in, fake, real string
	}{
		{"发票明细.pdf.exe", ".pdf", ".exe"},
		{"report.docx.scr", ".docx", ".scr"},
		{"photo.jpg.js", ".jpg", ".js"},
		// 版本号不是伪装：.11 不在文档后缀表里，这一条防的是最常见的误报形态。
		{"node-v22.11.0-x64.msi", "", ""},
		{"setup.exe", "", ""},
		{"年度报表.xlsx", "", ""},
		// 前一段像文档，后一段却不可执行——不构成伪装。
		{"handbook.pdf.bak", "", ""},
		{"", "", ""},
		{".exe", "", ""},
	}
	for _, c := range cases {
		fake, real := splitDoubleExtension(c.in)
		if fake != c.fake || real != c.real {
			t.Errorf("splitDoubleExtension(%q) = (%q,%q), want (%q,%q)",
				c.in, fake, real, c.fake, c.real)
		}
	}
}

func TestHasRTLOverride(t *testing.T) {
	if !hasRTLOverride("invoice‮fdp.exe") {
		t.Error("U+202E 未被识别")
	}
	if !hasRTLOverride("a‭b") {
		t.Error("U+202D 未被识别")
	}
	if hasRTLOverride("发票明细.pdf.exe") {
		t.Error("正常中文文件名被误判为含方向控制字符")
	}
}

func TestIsPublicBareIPHost(t *testing.T) {
	cases := map[string]bool{
		"45.61.136.11":  true,
		"8.8.8.8":       true,
		"2001:4860::64": true,
		// 内网与回环：企业里的软件分发服务器就长这样，误判这一类等于这个判据不可用。
		"192.168.1.30": false,
		"10.0.0.5":     false,
		"172.16.3.9":   false,
		"127.0.0.1":    false,
		"::1":          false,
		// IANA 划走的特殊用途段。这几条是实机验证补的：198.18.0.1 原先被判成公网 IP，
		// 那是 RFC 2544 基准段，也是 Clash / v2rayN 这类代理工具 TUN 虚拟网卡的默认
		// 网关——一台开着代理的机器上，本机服务的地址就长这样，11 条从本地服务导出的
		// payload 因此整片被报成「可执行文件下载自公网裸 IP」。
		"198.18.0.1":    false, // RFC 2544 / 代理 TUN 网卡
		"198.19.255.1":  false, // 同段的另一半，/15 不是 /16
		"100.64.0.1":    false, // CGNAT，Tailscale 分配的就是这一段
		"100.127.255.1": false,
		"203.0.113.5":   false, // TEST-NET-3
		"192.0.2.1":     false, // TEST-NET-1
		"198.51.100.7":  false, // TEST-NET-2
		"240.0.0.1":     false, // 保留段
		"2001:db8::1":   false, // IPv6 文档示例段
		// 紧邻特殊段的公网地址必须仍判为公网，否则等于把判据范围悄悄扩大了。
		"198.17.255.255": true,
		"198.20.0.1":     true,
		"100.63.255.255": true,
		"100.128.0.1":    true,
		// 域名不是裸 IP，哪怕它看起来像。
		"dl.google.com":  false,
		"1.2.3.4.nip.io": false,
		"":               false,
	}
	for host, want := range cases {
		if got := isPublicBareIPHost(host); got != want {
			t.Errorf("isPublicBareIPHost(%q) = %v, want %v", host, got, want)
		}
	}
}

// TestFileURIToPath Firefox 存的是 file:// URI，判据匹配的却是本地路径形态。
//
// 不还原的话，file:///C:/inetpub/... 里那个前导斜杠会让所有 Windows 路径判据
// 集体落空：Web 目录、自启目录、System32 一条都不会命中，而代码看上去都在。
func TestFileURIToPath(t *testing.T) {
	cases := map[string]string{
		"file:///C:/inetpub/wwwroot/a.aspx":       "C:/inetpub/wwwroot/a.aspx",
		"file:///home/zhangsan/Downloads/a.zip":   "/home/zhangsan/Downloads/a.zip",
		"file://localhost/etc/passwd":             "/etc/passwd",
		"file:///C:/Users/zs/My%20Documents/a.7z": "C:/Users/zs/My Documents/a.7z",
		"file:///tmp/%E6%8A%A5%E8%A1%A8.xlsx":     "/tmp/报表.xlsx",
		// 非法转义原样留着：解不出来的字节宁可如实保留，也不要静默吞掉一段路径。
		"file:///tmp/100%zz": "/tmp/100%zz",
		"/already/a/path":    "/already/a/path",
		"":                   "",
	}
	for in, want := range cases {
		if got := fileURIToPath(in); got != want {
			t.Errorf("fileURIToPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestBrowserTimeConversions 两家浏览器的时间纪元完全不同，换错就是几百年的偏差。
func TestBrowserTimeConversions(t *testing.T) {
	// 2026-03-14 09:30:00 UTC = Unix 1773480600 = Chrome 13417954200（+11644473600 秒）
	if got, ok := chromeTimeToTime(13417954200 * 1000000); !ok {
		t.Error("合法的 Chrome 时间戳被拒绝")
	} else if s := got.UTC().Format("2006-01-02 15:04:05"); s != "2026-03-14 09:30:00" {
		t.Errorf("Chrome 时间换算 = %s", s)
	}
	if got, ok := firefoxTimeToTime(1773480600 * 1000000); !ok {
		t.Error("合法的 Firefox 时间戳被拒绝")
	} else if s := got.UTC().Format("2006-01-02 15:04:05"); s != "2026-03-14 09:30:00" {
		t.Errorf("Firefox 时间换算 = %s", s)
	}
	// 越界的一律当「没有时间」，不能照原样写进报告：一条 1601 年或 2185 年的
	// 记录会让读报告的人怀疑整份数据，而这些值来自攻击者可写的文件。
	for _, bad := range []int64{0, -1, 1 << 62} {
		if _, ok := chromeTimeToTime(bad); ok {
			t.Errorf("chromeTimeToTime(%d) 应被拒绝", bad)
		}
		if _, ok := firefoxTimeToTime(bad); ok {
			t.Errorf("firefoxTimeToTime(%d) 应被拒绝", bad)
		}
	}
	// 未来时间戳：机器时钟略快容忍，未来一年不容忍。
	future := time.Now().AddDate(1, 0, 0).UnixMicro()
	if _, ok := firefoxTimeToTime(future); ok {
		t.Error("一年后的时间戳应被拒绝")
	}
}

// TestScanBrowserProfileEndToEnd 从数据库文件一路走到 EventLogItem。
func TestScanBrowserProfileEndToEnd(t *testing.T) {
	db, p := chromeFixtureProfile(t)
	hits, nv, nd := scanBrowserProfile(db, p)
	if nv != 419 || nd != 5 {
		t.Fatalf("解析计数 = %d 条访问 / %d 条下载, want 419 / 5", nv, nd)
	}
	items, groups := groupBrowserHits(hits)
	// 3 条下载 + 2 条访问，判据各不相同所以不合并。正常记录一条都不该进来——
	// 浏览历史属个人信息，无判定依据时不采集展示，这是判定逻辑的一部分而不是附加声明。
	if len(items) != 5 || groups != 5 {
		t.Fatalf("上报条目 = %d（%d 组）, want 5：%v", len(items), groups, itemDetails(items))
	}
	for _, it := range items {
		if it.Channel != "浏览器" {
			t.Errorf("Channel = %q, want 浏览器", it.Channel)
		}
		if it.RiskScore <= 0 || len(it.RiskReasons) == 0 {
			t.Errorf("条目缺少评分或理由: %+v", it)
		}
		// 账号必须出现在摘要里：一台机器上多个用户各有各的浏览器数据，
		// 少了它，时间线就对不上人。
		if !strings.Contains(it.Detail, "zhangsan") {
			t.Errorf("摘要里没有系统账号: %s", it.Detail)
		}
	}
}

// TestGroupBrowserHits 同一判据下的重复记录必须合成一条。
//
// 这一层是实机验证加出来的：一台正常开发机上，同一个本地服务导出的 11 个
// payload_*.exe 各占一条 high，同一台 OA 的十九个接口各占一条 medium——它们说的是
// 同一件事，却把 200 条的上报上限吃满了，真正重要的条目被挤在了截断线之外。
// 报告里连着一屏同样的理由，读的人第一反应也是把整个维度划过去。
func TestGroupBrowserHits(t *testing.T) {
	mk := func(group string, score int, hour int, detail string) browserHit {
		return browserHit{
			category: "浏览器下载记录", group: group, score: score, detail: detail,
			when:    time.Date(2026, 3, 14, hour, 0, 0, 0, time.Local),
			reasons: []string{"判据 " + group},
		}
	}
	hits := []browserHit{
		mk("dl|A", 40, 10, "a1.exe"),
		mk("dl|A", 70, 12, "a2.exe"), // 同组里分最高，应当被选为代表
		mk("dl|A", 70, 9, "a3.exe"),  // 同分但更早，攻击链里第一次出现更有价值
		mk("dl|B", 50, 15, "b1.exe"),
	}
	items, groups := groupBrowserHits(hits)
	if groups != 2 || len(items) != 2 {
		t.Fatalf("聚合结果 = %d 条 / %d 组, want 2 / 2：%v", len(items), groups, itemDetails(items))
	}
	// 排序按分数降序，A 组（70）在前。
	if items[0].Detail != "a3.exe" {
		t.Errorf("代表选取错误 = %q, want a3.exe（同分取最早）", items[0].Detail)
	}
	if items[0].RiskScore != 70 {
		t.Errorf("代表分数 = %d, want 70（取组内最高）", items[0].RiskScore)
	}
	// 合并了几条、跨多长时间，必须在理由里说清楚，否则使用者无从判断
	// 那条被展示的记录是孤例还是一整批里的一个。
	if !reasonContains(items[0].RiskReasons, "共 3 条") {
		t.Errorf("合并条数没有写进理由：%v", items[0].RiskReasons)
	}
	if !reasonContains(items[0].RiskReasons, "原样复核") {
		t.Errorf("理由里没有给出复核办法：%v", items[0].RiskReasons)
	}
	// 只有一条的组不加这句：凭空说「共 1 条」只会让人以为还有别的没显示。
	if reasonContains(items[1].RiskReasons, "共 1 条") {
		t.Errorf("单条组不该带合并说明：%v", items[1].RiskReasons)
	}

	// 判定函数返回的 reasons 切片是共用的，聚合时就地 append 会踩到别人的底层数组。
	orig := []string{"判据 X"}
	shared := []browserHit{
		{category: "c", group: "g", score: 10, reasons: orig},
		{category: "c", group: "g", score: 10, reasons: orig},
	}
	groupBrowserHits(shared)
	if len(orig) != 1 {
		t.Errorf("聚合改写了调用方的 reasons 切片：%v", orig)
	}
}

// TestBrowserTruncNotice 截断必须显式声明。
//
// 「未采集」与「无记录」必须能被区分：静默砍掉尾巴的报告，读的人会以为已经看全了。
func TestBrowserTruncNotice(t *testing.T) {
	it := browserTruncNotice(340, browserMaxItems)
	if shared.LevelFromScore(it.RiskScore) == model.RiskHigh {
		t.Errorf("采集自证不该占 high：%d 分", it.RiskScore)
	}
	for _, want := range []string{"340", shared.Itoa(browserMaxItems)} {
		if !strings.Contains(it.Detail+strings.Join(it.RiskReasons, " "), want) {
			t.Errorf("截断声明里没有 %q：%s / %v", want, it.Detail, it.RiskReasons)
		}
	}
}

func reasonContains(reasons []string, sub string) bool {
	for _, r := range reasons {
		if strings.Contains(r, sub) {
			return true
		}
	}
	return false
}

func itemDetails(items []model.EventLogItem) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.Detail)
	}
	return out
}
