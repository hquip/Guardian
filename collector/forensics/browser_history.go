package forensics

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// 浏览器历史与下载记录的采集入口（双平台）。
//
// 路径发现在这里，判定在 browser_history_parse.go。分开的理由是后者能在开发机上
// 跑真样本，前者只能在有对应浏览器的机器上验证。
//
// 数据都在 SQLite 文件里，用自研的最小只读解析器读（sqlite_reader.go）——本工具要
// 保持六平台 CGO_ENABLED=0 交叉编译，这排除了需要 CGO 的 go-sqlite3；而为了读三张表
// 引入一个纯 Go 的完整 SQLite 实现，会把一个只有两个直接依赖的取证工具变成依赖树
// 很宽的东西。

const (
	// browserMaxItems 上报条数上限，按聚合后的分组计数。
	//
	// 按分组而不是按原始记录计数，是实机验证改的：原先按记录算，一个本地服务反复
	// 导出的 11 个同名 payload 就吃掉了 11 个名额，200 条上限当场被同一件事刷满，
	// 真正需要看到的条目被挤到截断线之外。
	browserMaxItems = 200
	// browserMaxRawHits 聚合前保留的原始命中数上限，纯防御值。
	// 触到它会停止扫描后续配置文件，并通过 browserTruncNotice 声明。
	browserMaxRawHits = 20000
	// browserMaxRows 单张表读取的行数上限。一台用了几年的机器上 urls 表能有几万行，
	// 十万是留足余量的防御值；真触到了会通过 truncated 如实声明。
	browserMaxRows = 100000
	// browserMaxProfiles 扫描的配置文件数上限，防止在多用户机器上失控。
	browserMaxProfiles = 80
	// browserMaxDBSize 单个数据库的读取上限。History 正常是几 MB 到几十 MB。
	browserMaxDBSize = 256 << 20
)

// browserProfile 一个待解析的浏览器配置文件。
type browserProfile struct {
	Browser string // Chrome / Edge / Firefox …
	Profile string // 配置文件目录名（Default、Profile 1、xxxx.default-release）
	OSUser  string // 该配置文件所属的系统账号
	DBPath  string // History 或 places.sqlite 的完整路径
	Firefox bool   // 库结构走 Firefox 分支还是 Chromium 分支
}

// CollectBrowserHistory 采集浏览器下载记录与历史访问记录。
//
// 返回 EventLogItem 而不是新建维度，与 USB 接入、回收站删除一致：这些痕迹单独看
// 意义有限，要和「文件落地」「日志被清」在同一条时间轴上对齐才构成完整叙事——
// 「11:20 从某 IP 下载了 xxx.exe，11:22 该文件落地，11:25 出现异常外联」这种链条，
// 拆到三个维度里就再也串不起来了。
//
// 不受 -days 时间窗限制，理由同 USB / 回收站：浏览器历史不是滚动日志，一个半年前
// 下载、至今仍在运行的后门恰恰是最该看到的那条，按时间窗过滤会把它裁掉。
func CollectBrowserHistory() []model.EventLogItem {
	profiles := browserProfiles()
	if len(profiles) == 0 {
		return nil // 服务器上没装浏览器是常态，不产出任何声明
	}

	var hits []browserHit
	var failed []string // 读不动的库：必须说出来，见 browserReadFailNotice
	var walDirty []string
	visits, downloads, parsed := 0, 0, 0

	for _, p := range profiles {
		if wal := p.DBPath + "-wal"; fileNonEmpty(wal) {
			walDirty = append(walDirty, wal)
		}
		db, err := openBrowserDB(p.DBPath)
		if err != nil {
			failed = append(failed, p.DBPath+"（"+err.Error()+"）")
			continue
		}
		parsed++
		h, nv, nd := scanBrowserProfile(db, p)
		visits += nv
		downloads += nd
		hits = append(hits, h...)
		if len(hits) >= browserMaxRawHits {
			break
		}
	}

	out, groups := groupBrowserHits(hits)
	if len(out) > browserMaxItems {
		out = out[:browserMaxItems]
		out = append(out, browserTruncNotice(groups, browserMaxItems))
	}
	if len(failed) > 0 {
		out = append(out, browserReadFailNotice(failed))
	}
	if len(walDirty) > 0 {
		out = append(out, browserWALNotice(walDirty))
	}
	if parsed > 0 {
		out = append(out, browserCoverageNotice(parsed, len(profiles), visits, downloads, groups))
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].Time > out[j].Time
	})
	return out
}

// browserHit 一条命中判定的记录，聚合前的中间形态。
type browserHit struct {
	category string
	group    string // 聚合键：同一判据 + 同一具体对象
	when     time.Time
	detail   string
	score    int
	reasons  []string
}

// groupBrowserHits 把同一判据、同一对象的重复记录合成一条，返回条目与分组数。
//
// 这一步是实机验证加上的。一台正常开发机上，同一个本地服务导出的 11 个
// payload_*.exe 各占一条 high，同一台 OA 的十九个接口各占一条 medium——它们说的是
// 同一件事，却把 200 条的上报上限吃满了，真正重要的条目被挤在了截断线之外。
// 报告里一屏同样的理由，读的人第一反应也是把整个维度划过去。
//
// 聚合键用「类别 + 首条理由」：理由文本里已经带了具体对象（工具名、来源 IP、
// 落地目录），所以同键就是同一件事的重复；不同对象的理由天然不同，不会被并到一起。
func groupBrowserHits(hits []browserHit) ([]model.EventLogItem, int) {
	type agg struct {
		rep         browserHit
		n           int
		first, last time.Time
	}
	groups := map[string]*agg{}
	var order []string
	for _, h := range hits {
		g, ok := groups[h.group]
		if !ok {
			g = &agg{rep: h, first: h.when, last: h.when}
			groups[h.group] = g
			order = append(order, h.group)
		}
		g.n++
		// 代表选分最高的那条；同分取最早的一条——攻击链里第一次出现的时间
		// 比最后一次更有价值，它是「什么时候开始的」。
		if h.score > g.rep.score ||
			(h.score == g.rep.score && !h.when.IsZero() && (g.rep.when.IsZero() || h.when.Before(g.rep.when))) {
			g.rep = h
		}
		if h.when.IsZero() {
			continue
		}
		if g.first.IsZero() || h.when.Before(g.first) {
			g.first = h.when
		}
		if g.last.IsZero() || h.when.After(g.last) {
			g.last = h.when
		}
	}

	out := make([]model.EventLogItem, 0, len(order))
	for _, k := range order {
		g := groups[k]
		reasons := g.rep.reasons
		if g.n > 1 {
			// 复制一份再追加：reasons 直接来自判定函数返回的切片，
			// 就地 append 可能踩到别人的底层数组。
			reasons = append(append([]string(nil), reasons...),
				"同一判据下的同类记录共 "+shared.Itoa(g.n)+" 条（"+timeSpanText(g.first, g.last)+
					"），上面展示的是其中一条；其余不再单独列出，可按记录路径原样复核")
		}
		out = append(out, browserItem(g.rep.category, shared.FmtLocalTime(g.rep.when), g.rep.detail, g.rep.score, reasons))
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].Time > out[j].Time
	})
	return out, len(order)
}

// timeSpanText 把一组记录的时间跨度写成一句话。
func timeSpanText(first, last time.Time) string {
	f, l := shared.FmtLocalTime(first), shared.FmtLocalTime(last)
	switch {
	case f == "" && l == "":
		return "无时间信息"
	case f == l:
		return f
	default:
		return f + " ~ " + l
	}
}

// openBrowserDB 打开一个浏览器数据库，带体积上限。
func openBrowserDB(path string) (*sqliteDB, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() > browserMaxDBSize {
		return nil, errSQLiteTooBig
	}
	return openSQLite(path)
}

// scanBrowserProfile 解析一个配置文件，返回命中判定的记录与两类记录的总条数。
// 总条数用于采集自证：「解析了多少条、其中多少条命中」比单看结果更能说明问题。
func scanBrowserProfile(db *sqliteDB, p browserProfile) (hits []browserHit, nVisits, nDownloads int) {
	var dls []browserDownload
	var vs []browserVisit
	if p.Firefox {
		dls = firefoxDownloads(db, p)
		vs = firefoxVisits(db, p)
	} else {
		dls = chromeDownloads(db, p)
		vs = chromeVisits(db, p)
	}
	for _, d := range dls {
		if score, reasons := downloadVerdict(d); score > 0 {
			hits = append(hits, browserHit{
				category: "浏览器下载记录", group: "dl|" + reasons[0],
				when: d.Started, detail: downloadDetail(d), score: score, reasons: reasons,
			})
		}
	}
	for _, v := range vs {
		if score, reasons := visitVerdict(v); score > 0 {
			hits = append(hits, browserHit{
				category: "浏览器访问记录", group: "visit|" + reasons[0],
				when: v.Last, detail: visitDetail(v), score: score, reasons: reasons,
			})
		}
	}
	return hits, len(vs), len(dls)
}

func browserItem(category, when, detail string, score int, reasons []string) model.EventLogItem {
	var r shared.RiskAccumulator
	r.Merge(score, reasons)
	lvl, sc, rr := r.Result()
	return model.EventLogItem{
		Time:        when,
		Channel:     "浏览器",
		Category:    category,
		Detail:      detail,
		RiskLevel:   lvl,
		RiskScore:   sc,
		RiskReasons: rr,
	}
}

// chromeDownloads 读 Chromium 系的 downloads 表，并用 downloads_url_chains 补上来源 URL。
//
// 来源 URL 单独在一张表里，是因为一次下载可能经过多次跳转，Chrome 把整条链都存下来。
// 取链上最后一跳（chain_index 最大的那条）：那才是文件真正的下载地址，
// 而中间的跳转地址在报告里会误导人——它们通常是正常的短链或分发页。
func chromeDownloads(db *sqliteDB, p browserProfile) []browserDownload {
	rows, _, err := db.readTable("downloads", browserMaxRows)
	if err != nil {
		return nil
	}
	chains := map[int64]struct {
		idx int64
		url string
	}{}
	if crows, _, err := db.readTable("downloads_url_chains", browserMaxRows); err == nil {
		for _, r := range crows {
			id, ok := r.Num("id")
			if !ok {
				continue
			}
			i, _ := r.Num("chain_index")
			if cur, seen := chains[id]; !seen || i >= cur.idx {
				chains[id] = struct {
					idx int64
					url string
				}{i, r.Str("url")}
			}
		}
	}

	out := make([]browserDownload, 0, len(rows))
	for _, r := range rows {
		d := browserDownload{
			Browser: p.Browser, Profile: p.Profile, OSUser: p.OSUser, DBPath: p.DBPath,
			TargetPath: r.Str("target_path"),
			TabURL:     r.Str("tab_url"),
			Referrer:   r.Str("referrer"),
		}
		if d.TargetPath == "" {
			d.TargetPath = r.Str("current_path")
		}
		if id, ok := r.Num("id"); ok {
			d.SourceURL = chains[id].url
		}
		if d.SourceURL == "" {
			d.SourceURL = r.Str("tab_url")
		}
		if n, ok := r.Num("received_bytes"); ok {
			d.Bytes = n
		}
		if n, ok := r.Num("danger_type"); ok {
			d.Danger = int(n)
		}
		if t, ok := r.Num("start_time"); ok {
			d.Started, _ = chromeTimeToTime(t)
		}
		out = append(out, d)
	}
	return out
}

// chromeVisits 读 Chromium 系的 urls 表。
func chromeVisits(db *sqliteDB, p browserProfile) []browserVisit {
	rows, _, err := db.readTable("urls", browserMaxRows)
	if err != nil {
		return nil
	}
	out := make([]browserVisit, 0, len(rows))
	for _, r := range rows {
		v := browserVisit{
			Browser: p.Browser, Profile: p.Profile, OSUser: p.OSUser, DBPath: p.DBPath,
			URL:   r.Str("url"),
			Title: r.Str("title"),
		}
		v.Visits, _ = r.Num("visit_count")
		v.Typed, _ = r.Num("typed_count")
		if t, ok := r.Num("last_visit_time"); ok {
			v.Last, _ = chromeTimeToTime(t)
		}
		out = append(out, v)
	}
	return out
}

// firefoxVisits 读 places.sqlite 的 moz_places 表。
func firefoxVisits(db *sqliteDB, p browserProfile) []browserVisit {
	rows, _, err := db.readTable("moz_places", browserMaxRows)
	if err != nil {
		return nil
	}
	out := make([]browserVisit, 0, len(rows))
	for _, r := range rows {
		v := browserVisit{
			Browser: p.Browser, Profile: p.Profile, OSUser: p.OSUser, DBPath: p.DBPath,
			URL:   r.Str("url"),
			Title: r.Str("title"),
		}
		v.Visits, _ = r.Num("visit_count")
		v.Typed, _ = r.Num("typed")
		if t, ok := r.Num("last_visit_date"); ok {
			v.Last, _ = firefoxTimeToTime(t)
		}
		out = append(out, v)
	}
	return out
}

// firefoxDownloads 从 places.sqlite 的注解表里还原下载记录。
//
// Firefox 不像 Chrome 有专门的 downloads 表：下载被记成 moz_places 里的一条访问
// （URL 就是下载地址），再挂一条 moz_annos 注解指出文件落到了哪里。属性名存在
// moz_anno_attributes 里，所以要三张表接起来才拿得到一条完整记录。
func firefoxDownloads(db *sqliteDB, p browserProfile) []browserDownload {
	attrs, _, err := db.readTable("moz_anno_attributes", browserMaxRows)
	if err != nil {
		return nil
	}
	var destAttr int64 = -1
	for _, r := range attrs {
		if r.Str("name") == "downloads/destinationFileURI" {
			if id, ok := r.Num("id"); ok {
				destAttr = id
			}
		}
	}
	if destAttr < 0 {
		return nil // 这个配置文件里没有下载记录
	}
	annos, _, err := db.readTable("moz_annos", browserMaxRows)
	if err != nil {
		return nil
	}
	places, _, err := db.readTable("moz_places", browserMaxRows)
	if err != nil {
		return nil
	}
	srcByID := map[int64]string{}
	for _, r := range places {
		if id, ok := r.Num("id"); ok {
			srcByID[id] = r.Str("url")
		}
	}

	var out []browserDownload
	for _, r := range annos {
		if a, ok := r.Num("anno_attribute_id"); !ok || a != destAttr {
			continue
		}
		pid, _ := r.Num("place_id")
		d := browserDownload{
			Browser: p.Browser, Profile: p.Profile, OSUser: p.OSUser, DBPath: p.DBPath,
			TargetPath: fileURIToPath(r.Str("content")),
			SourceURL:  srcByID[pid],
		}
		if t, ok := r.Num("dateAdded"); ok {
			d.Started, _ = firefoxTimeToTime(t)
		}
		out = append(out, d)
	}
	return out
}

// fileURIToPath 把 Firefox 存的 file:// URI 还原成本地路径。
//
// 必须还原，不能原样拿去判定：落地位置的所有判据（Web 目录、自启目录、System32）
// 匹配的都是路径形态，而 file:///C:/inetpub/... 里那个前导斜杠会让 Windows 路径
// 的匹配全部落空——判据看着都在，实际一条都不会命中。
func fileURIToPath(uri string) string {
	if uri == "" {
		return ""
	}
	if !strings.HasPrefix(strings.ToLower(uri), "file://") {
		return uri
	}
	p := uri[len("file://"):]
	p = strings.TrimPrefix(p, "localhost")
	// %20 之类的转义要解开，否则报告里出现的路径没法直接拿去核对。
	p = unescapeFileURI(p)
	// file:///C:/x → C:/x；Linux 的 file:///home/x 要保留前导斜杠。
	if len(p) >= 3 && p[0] == '/' && isASCIILetter(p[1]) && p[2] == ':' {
		p = p[1:]
	}
	return p
}

func isASCIILetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// unescapeFileURI 解开 URI 里的 %XX 转义。非法转义原样保留——
// 解不出来的字节宁可如实留着，也不要静默丢掉一段路径。
func unescapeFileURI(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			h1, ok1 := hexNibble(s[i+1])
			h2, ok2 := hexNibble(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(h1<<4 | h2)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// browserProfiles 枚举本机所有用户的浏览器配置文件。
//
// 遍历所有用户而不只是当前用户，这一条和回收站是同一个道理：应急时用哪个账号跑
// 这个工具是偶然的，而攻击者用的通常不是那个账号。只查自己的话，得到的空结果会被
// 当成「全机没有可疑下载」，那是错的。
func browserProfiles() []browserProfile {
	var out []browserProfile
	for _, home := range userHomeDirs() {
		user := filepath.Base(home)
		for _, c := range chromiumRootsIn(home) {
			out = append(out, chromiumProfilesIn(c.root, c.browser, user)...)
		}
		for _, root := range firefoxRootsIn(home) {
			out = append(out, firefoxProfilesIn(root, user)...)
		}
		if len(out) >= browserMaxProfiles {
			return out[:browserMaxProfiles]
		}
	}
	return out
}

// chromiumRoot 一个 Chromium 系浏览器的 User Data 目录及其显示名。
type chromiumRoot struct {
	browser string
	root    string
}

// chromiumRootsIn 列出某个用户主目录下所有 Chromium 系浏览器的 User Data 目录。
//
// 国产 Chromium 分支（360、QQ、搜狗）单独列出来，不是凑数：国内的政企机器上它们
// 往往是唯一装着的浏览器，漏掉就等于这台机器整个维度是空的——而空结果在报告里
// 和「查过了，没问题」长得一样。
func chromiumRootsIn(home string) []chromiumRoot {
	var subs []struct{ name, rel string }
	if runtime.GOOS == "windows" {
		subs = []struct{ name, rel string }{
			{"Chrome", `AppData\Local\Google\Chrome\User Data`},
			{"Edge", `AppData\Local\Microsoft\Edge\User Data`},
			{"Brave", `AppData\Local\BraveSoftware\Brave-Browser\User Data`},
			{"Chromium", `AppData\Local\Chromium\User Data`},
			{"Opera", `AppData\Roaming\Opera Software\Opera Stable`},
			{"Vivaldi", `AppData\Local\Vivaldi\User Data`},
			{"360安全浏览器", `AppData\Local\360ChromeX\Chrome\User Data`},
			{"360极速浏览器", `AppData\Local\360Chrome\Chrome\User Data`},
			{"QQ浏览器", `AppData\Local\Tencent\QQBrowser\User Data`},
			{"搜狗浏览器", `AppData\Roaming\SogouExplorer\Webkit\User Data`},
		}
	} else {
		subs = []struct{ name, rel string }{
			{"Chrome", ".config/google-chrome"},
			{"Edge", ".config/microsoft-edge"},
			{"Chromium", ".config/chromium"},
			{"Brave", ".config/BraveSoftware/Brave-Browser"},
			{"Vivaldi", ".config/vivaldi"},
			{"Opera", ".config/opera"},
			// snap / flatpak 安装的 Chromium：路径完全不同，而 Ubuntu 的默认
			// Chromium 就是 snap 包，只查 .config 会一条都找不到。
			{"Chromium(snap)", "snap/chromium/common/chromium"},
			{"Chrome(flatpak)", ".var/app/com.google.Chrome/config/google-chrome"},
			{"统信浏览器", ".config/uosbrowser"},
			{"统信浏览器", ".config/browser"},
			{"360浏览器", ".config/browser360-cn-stable"},
		}
	}
	var out []chromiumRoot
	for _, s := range subs {
		p := filepath.Join(home, filepath.FromSlash(s.rel))
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			out = append(out, chromiumRoot{s.name, p})
		}
	}
	return out
}

// chromiumProfilesIn 在一个 User Data 目录下找出所有带 History 的配置文件。
func chromiumProfilesIn(root, browser, user string) []browserProfile {
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []browserProfile
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		// 配置文件目录名不固定：Default、Profile 1、Guest Profile，以及企业策略
		// 下的自定义名。与其维护一张名字表，不如直接看目录里有没有 History——
		// 有就是配置文件，这个判据不会随浏览器版本变。
		db := filepath.Join(root, e.Name(), "History")
		if st, err := os.Stat(db); err != nil || st.IsDir() {
			continue
		}
		out = append(out, browserProfile{
			Browser: browser, Profile: e.Name(), OSUser: user, DBPath: db,
		})
	}
	return out
}

// firefoxRootsIn 列出某个用户主目录下 Firefox 的 profiles 根目录。
func firefoxRootsIn(home string) []string {
	var rels []string
	if runtime.GOOS == "windows" {
		rels = []string{`AppData\Roaming\Mozilla\Firefox\Profiles`}
	} else {
		rels = []string{
			".mozilla/firefox",
			"snap/firefox/common/.mozilla/firefox",          // Ubuntu 默认的 snap 包
			".var/app/org.mozilla.firefox/.mozilla/firefox", // flatpak
			".thunderbird",                                  // 同一套 places 结构
		}
	}
	var out []string
	for _, rel := range rels {
		p := filepath.Join(home, filepath.FromSlash(rel))
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			out = append(out, p)
		}
	}
	return out
}

// firefoxProfilesIn 在 profiles 根目录下找出所有带 places.sqlite 的配置文件。
func firefoxProfilesIn(root, user string) []browserProfile {
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []browserProfile
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		db := filepath.Join(root, e.Name(), "places.sqlite")
		if st, err := os.Stat(db); err != nil || st.IsDir() {
			continue
		}
		out = append(out, browserProfile{
			Browser: "Firefox", Profile: e.Name(), OSUser: user, DBPath: db, Firefox: true,
		})
	}
	return out
}

// userHomeDirs 列出本机所有用户的主目录。
func userHomeDirs() []string {
	var pats []string
	if runtime.GOOS == "windows" {
		drive := os.Getenv("SystemDrive")
		if drive == "" {
			drive = "C:"
		}
		pats = []string{drive + `\Users\*`}
	} else {
		pats = []string{"/home/*", "/root", "/Users/*"}
	}
	seen := map[string]bool{}
	var out []string
	for _, pat := range pats {
		matches := []string{pat}
		if strings.ContainsAny(pat, "*?[") {
			matches, _ = filepath.Glob(pat)
		}
		for _, m := range matches {
			if st, err := os.Stat(m); err != nil || !st.IsDir() {
				continue
			}
			// 这几个不是真实用户，是模板与共享目录，里面的 History 要么不存在
			// 要么是空壳，扫它们只会拖时间。
			switch strings.ToLower(filepath.Base(m)) {
			case "public", "default", "default user", "all users", "shared":
				continue
			}
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	// 当前用户的主目录兜底：容器里、非常规部署下 /home 可能是空的，
	// 而 UserHomeDir 拿到的那个仍然有数据。
	if h, err := os.UserHomeDir(); err == nil && h != "" && !seen[h] {
		out = append(out, h)
	}
	return out
}

func fileNonEmpty(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir() && st.Size() > 0
}

// browserReadFailNotice 数据库读取失败时的显式声明。
//
// 与 USB / 回收站同一条红线：使用者看到「无可疑下载记录」会当成阴性结论用于定案，
// 而读不到文件时的空结果什么都不能说明。别人账号的浏览器数据在非管理员身份下
// 一律读不到，而那恰恰是最需要查的部分。
func browserReadFailNotice(items []string) model.EventLogItem {
	show := items
	if len(show) > 5 {
		show = show[:5]
	}
	var r shared.RiskAccumulator
	r.Add(35, "有 "+shared.Itoa(len(items))+" 个浏览器数据库无法读取（"+strings.Join(show, "；")+
		" 等），这些配置文件的历史与下载记录本次未采集")
	r.Add(0, "该结果为「未采集」而非「无记录」，不能作为「未发生可疑下载/访问」的依据")
	r.Add(0, "常见原因有两个：浏览器正在运行占用文件，或该数据属于其他账号。"+
		"可先关闭对应浏览器，再以管理员/root 身份重跑本工具")
	lvl, sc, rr := r.Result()
	return model.EventLogItem{
		Channel:     "浏览器",
		Category:    "浏览器记录采集受限",
		Detail:      "部分浏览器数据库读取失败，历史与下载记录未完整采集",
		RiskLevel:   lvl,
		RiskScore:   sc,
		RiskReasons: rr,
	}
}

// browserWALNotice 存在未合并的 WAL 时的盲区声明。
//
// SQLite 的预写日志：已提交但尚未合并回主库的记录只存在于 -wal 文件里。本解析器
// 只读主库，所以浏览器还开着的时候，最近这一段访问和下载是看不到的——而应急场景下
// 「最近这一段」往往正是要查的那一段。
//
// 不解析 WAL 是个明确的取舍：WAL 有自己的帧格式、校验和与检查点语义，写一份没有
// 真实样本可验证的实现，产出的可能是过期或半截的记录，那比看不到更糟。说清楚盲区，
// 并给出补齐的办法，比装作看全了要诚实。
func browserWALNotice(wals []string) model.EventLogItem {
	show := wals
	if len(show) > 5 {
		show = show[:5]
	}
	var r shared.RiskAccumulator
	r.Add(30, "有 "+shared.Itoa(len(wals))+" 个浏览器数据库存在未合并的预写日志 WAL（"+
		strings.Join(show, "；")+" 等）")
	r.Add(0, "WAL 里是已提交但还没写回主库的记录，本工具只解析主库，因此最近一段时间的"+
		"访问与下载可能不在本次结果中")
	r.Add(0, "补齐办法：完全退出对应浏览器（它会在退出时把 WAL 合并回主库），再重跑本工具")
	lvl, sc, rr := r.Result()
	return model.EventLogItem{
		Channel:     "浏览器",
		Category:    "浏览器记录存在盲区",
		Detail:      "浏览器数据库存在未合并的 WAL，最近的记录可能未被采集",
		RiskLevel:   lvl,
		RiskScore:   sc,
		RiskReasons: rr,
	}
}

// browserTruncNotice 上报条数触到上限时的截断声明。
//
// 静默截断在取证工具里是不可接受的：被裁掉的部分在报告上和「没有」长得一样，
// 而这里是按分数降序裁的，留下的是分最高的一批——这个规则本身也要说出来，
// 否则使用者没法判断「没看到某条」意味着什么。
func browserTruncNotice(groups, shown int) model.EventLogItem {
	var r shared.RiskAccumulator
	r.Add(30, "浏览器记录命中 "+shared.Itoa(groups)+" 组判定，超过单次上报上限，只展示了分数最高的 "+
		shared.Itoa(shown)+" 组")
	r.Add(0, "未展示的 "+shared.Itoa(groups-shown)+" 组不代表不存在问题，只是分数较低；"+
		"命中这么多组本身就不正常，建议直接按报告里的数据库路径做人工复核")
	lvl, sc, rr := r.Result()
	return model.EventLogItem{
		Channel:     "浏览器",
		Category:    "浏览器记录上报被截断",
		Detail:      "命中判定的浏览器记录超过上报上限，结果不完整",
		RiskLevel:   lvl,
		RiskScore:   sc,
		RiskReasons: rr,
	}
}

// browserCoverageNotice 采集自证：解析了多少、命中了多少。
//
// 这条是信息项，不加分。它存在的理由是让「这个维度真的跑了」可被验证——
// 没有它的话，「浏览器一栏是空的」既可能是干净，也可能是路径没匹配上、
// 库结构变了、判定写错了，而这几种情况在报告上长得一模一样。
func browserCoverageNotice(parsed, total, visits, downloads, groups int) model.EventLogItem {
	var r shared.RiskAccumulator
	r.Add(0, "已解析 "+shared.Itoa(parsed)+"/"+shared.Itoa(total)+" 个浏览器配置文件，共 "+
		shared.Itoa(visits)+" 条访问记录、"+shared.Itoa(downloads)+" 条下载记录")
	r.Add(0, "其中 "+shared.Itoa(groups)+" 组命中判定并上报（同一判据下的重复记录已合并为一条）；"+
		"未命中的正常浏览记录不进入报告（浏览历史属个人信息，无判定依据时不予采集展示）")
	lvl, sc, rr := r.Result()
	return model.EventLogItem{
		Channel:  "浏览器",
		Category: "浏览器记录采集情况",
		Detail: "浏览器历史与下载记录采集完成：" + shared.Itoa(visits) + " 条访问、" +
			shared.Itoa(downloads) + " 条下载，命中 " + shared.Itoa(groups) + " 组",
		RiskLevel:   lvl,
		RiskScore:   sc,
		RiskReasons: rr,
	}
}
