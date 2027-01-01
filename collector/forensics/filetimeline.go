package forensics

import (
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	TimelineRecentDays     = 7     // 收录最近 N 天内创建/修改的可疑文件
	timelineMaxFilesPerDir = 80000 // 单根目录遍历文件数上限，防极端大目录拖慢
	TimelineMaxItems       = 400   // 最终上报条数上限（按风险 + 时间取前 N）
	timelineStagedReserve  = 20
	timelineHashMaxSize    = 8 * 1024 * 1024 // 仅对 <=8MB 的文件算哈希（便于 IOC 比对）
)

// timelineScriptExt 脚本类后缀（Web/解释型）。近期出现在 Web/可写目录高度可疑。
var TimelineScriptExt = map[string]bool{
	".php": true, ".php3": true, ".php4": true, ".php5": true, ".phtml": true, ".pht": true,
	".jsp": true, ".jspx": true, ".jspf": true, ".asp": true, ".aspx": true, ".ashx": true,
	".asmx": true, ".cer": true, ".cdx": true, ".py": true, ".pl": true, ".rb": true,
	".sh": true, ".bash": true, ".lua": true, ".ps1": true, ".vbs": true, ".bat": true,
	".cmd": true,
}

// timelineExecExt 可执行/库类后缀。近期落地（尤其临时目录）多为载荷。
var TimelineExecExt = map[string]bool{
	".exe": true, ".dll": true, ".so": true, ".elf": true, ".bin": true, ".ko": true,
	".scr": true, ".com": true, ".jar": true, ".msi": true, ".sys": true, ".out": true,
}

// timelineNameKeywords 文件名含这些关键词时加权（后门 / 反弹 / 提权 / 内存马家族常见命名）。
var timelineNameKeywords = []string{
	"shell", "backdoor", "door", "rootkit", "reverse", "bindshell", "exploit",
	"payload", "hack", "webshell", "godzilla", "behinder", "regeorg",
	"tunnel", "frpc", "frps", "nps", "cobaltstrike", "beacon",
}

// timelineSkipDirNames 遍历时跳过的噪音子目录（依赖库 / 版本库 / 缓存），降噪提速。
var TimelineSkipDirNames = map[string]bool{
	"node_modules": true, ".git": true, ".svn": true, "vendor": true,
	"site-packages": true, "__pycache__": true, ".cache": true,
	// IDE / AI 助手 / 编辑器工作目录：大量插件与会话产物，属噪声非取证目标
	".cursor": true, ".claude": true, ".vscode": true, ".vscode-server": true,
	".antigravity": true, ".vs": true, ".idea": true,
	// 包管理器 / 构建缓存：海量第三方代码，常含 PowerShell/下载 片段引发误报
	".gradle": true, ".m2": true, ".nuget": true, ".npm": true, ".cargo": true,
}

// timelineDirs 返回当前平台需要重点排查的「落地」目录（攻击者上传/释放文件高发区）。
func TimelineDirs() []string {
	if runtime.GOOS == "windows" {
		dirs := []string{
			os.TempDir(), `C:\Windows\Temp`, `C:\ProgramData`,
			`C:\Windows\Tasks`, `C:\Windows\System32\Tasks`,
			`C:\inetpub\wwwroot`, `C:\wwwroot`, `D:\wwwroot`,
			`C:\phpstudy_pro\WWW`, `C:\phpStudy\WWW`, `C:\Apache24\htdocs`, `D:\website`,
		}
		if u := os.Getenv("USERPROFILE"); u != "" {
			dirs = append(dirs, filepath.Dir(u)) // 一般是 C:\Users
		} else {
			dirs = append(dirs, `C:\Users`)
		}
		return dirs
	}
	// Linux / 其它 Unix
	return []string{
		"/tmp", "/var/tmp", "/dev/shm", "/run/shm",
		"/var/www", "/var/www/html", "/usr/share/nginx/html", "/usr/local/nginx/html",
		"/home/wwwroot", "/www/wwwroot", "/data/wwwroot",
		"/home", "/root", "/opt", "/etc",
		"/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/usr/sbin", "/bin", "/sbin",
		"/var/spool/cron", "/etc/cron.d",
	}
}

// CollectFileTimeline 扫描高频「落地」目录，收录最近 timelineRecentDays 天内创建/修改的
// 可疑文件（脚本 / 可执行 / 临时目录落地 / 系统二进制被改 / 恶意命名 / 隐藏），按风险与时间
// 排序构成文件时间线。对应应急 SOP：
//
//	find / -type f -mtime -1 \( -name "*.php" -o -name "*.sh" -o -name "*.so" \) -printf '%TY-%Tm-%Td %TH:%TM:%S %p\n'
func CollectFileTimeline(days int, collectConfig func(int) []model.FileTimelineItem) []model.FileTimelineItem {
	src := shared.SourceFor(model.DimFileTimeline, shared.PartFileWalk)
	// 默认仍是 timelineRecentDays（7 天，窗口直接反映为遍历时长），但命令行 -days 设了
	// 全局口径时要跟着走。原先这里自己判 days <= 0 直接落到 7，是 -days 在这个维度上
	// 完全失效的原因：用户把窗口拉到 90 天，文件时间线仍只看 7 天，报告里也没有一句话
	// 说明这个差别——而文件时间线恰恰是最主要的那个维度。
	days = shared.EffectiveDays(days, TimelineRecentDays)
	out := collectFileTimeline(TimelineDirs(), days, timelineMaxFilesPerDir, src)
	if collectConfig != nil {
		out = append(out, collectConfig(days)...)
	}
	return RankAndCapTimeline(out, days)
}

func collectFileTimeline(roots []string, days, maxFiles int, src model.SourceScope) []model.FileTimelineItem {
	cutoff := time.Now().AddDate(0, 0, -days)
	now := time.Now()
	seen := map[string]bool{}
	hashCache := map[string]string{}
	pkgOwnedEtc := shared.LoadPkgOwnedEtc()
	var out []model.FileTimelineItem
	foundDir := false
	unreadable := false
	walked := map[string]bool{}

	for _, root := range timelineRootOrder(roots) {
		fi, err := os.Stat(root)
		if err != nil {
			if st, ok := model.ClassifyFileErr(err); ok && st == model.SourceNoPermission {
				src.NoPermission(root, "无权限访问目录："+err.Error())
				unreadable = true
			} else if !os.IsNotExist(err) {
				src.Unavailable(root, err.Error())
				unreadable = true
			}
			continue
		}
		if !fi.IsDir() {
			continue
		}
		foundDir = true
		count := 0
		hitLimit := false
		readErrors := false
		walkErr := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			recordError := func(err error) {
				readErrors = true
				if state, _ := model.ClassifyFileErr(err); state == model.SourceNoPermission {
					src.NoPermission(path, err.Error())
				} else {
					src.Unavailable(path, err.Error())
				}
			}
			if err != nil {
				recordError(err)
				return nil
			}
			if entry.IsDir() {
				if walked[shared.PathKey(path)] || TimelineSkipDirNames[strings.ToLower(entry.Name())] {
					return filepath.SkipDir
				}
				return nil
			}
			if count == maxFiles {
				hitLimit = true
				return filepath.SkipAll
			}
			count++
			info, err := entry.Info()
			if err != nil {
				recordError(err)
				return nil
			}
			if info.ModTime().Before(cutoff) && !RecentByTrustedTime(info, cutoff) {
				// mtime 在回溯窗口之外就跳过——但 mtime 恰恰是攻击者一次 utimes 调用就能改掉的，
				// 只按它过滤等于主动把 timestomped 的文件排除在时间线之外。所以再用改不动的
				// ctime / 创建时间兜一层：那两个时间落在窗口内，说明文件近期确实被动过。
				// 靠这条兜底进来的文件不会照单收录，scoreTimelineFile 会要求它攒够篡改迹象分。
				return nil
			}
			if seen[path] {
				return nil
			}
			item, ok := scoreTimelineFile(path, info, now, cutoff, hashCache, pkgOwnedEtc)
			if !ok {
				return nil
			}
			seen[path] = true
			out = append(out, item)
			return nil
		})
		walked[shared.PathKey(root)] = true
		switch {
		case walkErr != nil:
			src.Unavailable(root, walkErr.Error())
		case hitLimit:
			src.HitLimit(root, count, "单目录遍历达到上限 "+shared.Itoa(maxFiles)+" 文件，已截断")
		case !readErrors:
			src.Read(root, count, "")
		}
	}
	if !foundDir && !unreadable {
		src.NotFound("常见落地目录", "候选遍历目录在本机均不存在")
	}

	return out
}

// Walk explicit nested roots before their parents so each retains its own visit budget.
func timelineRootOrder(roots []string) []string {
	var ordered []string
	added := map[string]bool{}
	var add func(string)
	add = func(root string) {
		root = filepath.Clean(root)
		key := shared.PathKey(root)
		if added[key] {
			return
		}
		for _, candidate := range roots {
			rel, err := filepath.Rel(key, shared.PathKey(filepath.Clean(candidate)))
			if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				add(candidate)
			}
		}
		added[key] = true
		ordered = append(ordered, root)
	}
	for _, root := range roots {
		add(root)
	}
	return ordered
}

func RankAndCapTimeline(out []model.FileTimelineItem, days int) []model.FileTimelineItem {
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		if left, right := max(out[i].EvidenceScore(), out[i].RiskScore), max(out[j].EvidenceScore(), out[j].RiskScore); left != right {
			return left > right
		}
		return out[i].ModUnix > out[j].ModUnix
	})
	return applyTimelineCap(out, days)
}

// applyTimelineCap 按上限截断上报清单，并在触顶时把截断声明插到最前面。
//
// 单独提成函数是为了能测「没触顶」那个方向。留在 CollectFileTimeline 里的话，条目数取决于
// 跑测试的那台机器：本机默认窗口的候选就有 982 条、稳定触顶，于是「未触顶时不得产出声明」
// 那条断言在本机永远走不到——把判定条件改成 if true 注入一个必然误报，测试照样全绿（这是
// 实际验出来的）。而误报方向同样有害：凭空多出一条「有证据被丢弃」的声明，会让人去追一批
// 并不存在的条目。
func applyTimelineCap(out []model.FileTimelineItem, days int) []model.FileTimelineItem {
	if len(out) <= TimelineMaxItems {
		return out
	}
	dropped := len(out) - TimelineMaxItems
	out = retainStagedTimelineEvidence(out)
	shared.SourceFor(model.DimFileTimeline, shared.PartFileWalk).HitLimit(
		"文件时间线上报汇总",
		len(out),
		"上报条数达到上限 "+shared.Itoa(TimelineMaxItems)+"，已丢弃 "+shared.Itoa(dropped)+" 条",
	)
	// 声明放在最前面，而且必须在截断之后构造。
	//
	// 之后构造：否则它自己会被截掉，而那正是它要报告的那件事。
	// 放最前面：它是关于整份清单的元信息，不是一个可疑文件，不该按风险分跟真实条目排在
	// 一起。放末尾实测出来是第 402 行——一份 400 条的表格，最后一行没人会看到，声明写了
	// 等于没写。插在开头也不影响其余条目的相对顺序。
	return append([]model.FileTimelineItem{timelineTruncNotice(dropped, len(out), days)}, out...)
}

func retainStagedTimelineEvidence(ranked []model.FileTimelineItem) []model.FileTimelineItem {
	head := ranked[:TimelineMaxItems]
	var staged int
	for _, item := range head {
		if ok, _ := shared.StagedDataFile(item.Path); ok {
			staged++
		}
	}
	if staged >= timelineStagedReserve {
		return head
	}
	var keep []model.FileTimelineItem
	var dropped [TimelineMaxItems]bool
	last := len(head) - 1
	for _, item := range ranked[TimelineMaxItems:] {
		if ok, _ := shared.StagedDataFile(item.Path); !ok {
			continue
		}
		for last >= 0 {
			entry := head[last]
			isStaged, _ := shared.StagedDataFile(entry.Path)
			if !isStaged && entry.RiskLevel != model.RiskHigh && entry.RiskScore < shared.RiskHighMin {
				break
			}
			last--
		}
		if last < 0 {
			break
		}
		dropped[last] = true
		last--
		keep = append(keep, item)
		if staged+len(keep) >= timelineStagedReserve {
			break
		}
	}
	if len(keep) == 0 {
		return head
	}
	out := make([]model.FileTimelineItem, 0, TimelineMaxItems)
	for i, item := range head {
		if !dropped[i] {
			out = append(out, item)
		}
	}
	return append(out, keep...)
}

// timelineTruncNotice 在上报条数触顶时声明「这份清单是截断过的」。
//
// 不声明的话，撞上限与没撞上限在界面上完全一样，而这个上限在真实机器上很容易撞到：
// 一台普通开发机默认扫描就恰好满额 400 条。
//
// 最坏的读法出现在调大回溯天数之后。用户把 -days 从 7 改到 365，期望看到更早的痕迹，
// 拿到的条数却一模一样（都是 400），于是合理地得出「更早没有可疑文件」——而事实是
// 更早的文件确实被算进来了，只是按风险排序后挤掉了同样数量的低分条目。他据此排除掉的
// 那段时间，恰恰是自己刚刚主动要求去查的。
//
// 截断本身保留高分项，方向是对的，不必改；缺的只是把这件事说出来。与超时声明、平台缺口
// 声明同一条线：一份结果必须能自己说明哪里是不完整的。
func timelineTruncNotice(dropped, kept, days int) model.FileTimelineItem {
	var r shared.RiskAccumulator
	r.Add(30, "文件时间线上报条数触顶（上限 "+shared.Itoa(TimelineMaxItems)+" 条），已丢弃 "+
		shared.Itoa(dropped)+" 条，本次呈现 "+shared.Itoa(kept)+" 条，优先保留高风险与少量数据归集线索")
	r.Add(0, "该结果为「未全部呈现」而非「仅此 "+shared.Itoa(kept)+" 条可疑文件」，条目总数不能作为排查完整度的依据")
	r.Add(0, "被丢弃的是排序后分数最低的部分，高风险条目不会因此丢失；"+
		"但若正在按时间做关联分析，注意本清单在本次回溯窗口（"+shared.Itoa(days)+" 天）内并不完整")
	r.Add(0, "调大 -days 后条目数不再增长即为触顶所致，不能读成「更早没有痕迹」；"+
		"缩小回溯天数或用 -table filetimeline 导出后自行筛选可看到分布")
	lvl, sc, rr := r.Result()
	return model.FileTimelineItem{
		Name: "文件时间线呈现受限",
		// Path 承载说明全文而不是一个占位符。-table filetimeline 导出的 TSV 只有
		// modTime/trustTime/risk/path/size 五列，不含 Name 与 RiskReasons——占位符
		// 在下游长成一行「- medium (全部扫描根目录) 0」，等于什么都没说，而 TSV 恰恰是
		// 拿去 grep/awk 做批量筛查的那条路径。不为一个条目改动固定列结构，改让这一列自解释。
		Path: "(本条为采集声明，非文件) 文件时间线上报条数触顶，上限 " + shared.Itoa(TimelineMaxItems) +
			" 条，已丢弃 " + shared.Itoa(dropped) + " 条低风险条目",
		RiskLevel:   lvl,
		RiskScore:   sc,
		RiskReasons: rr,
	}
}

// scoreTimelineFile 判定单个近期文件是否值得收录并评分。返回 (item, true) 表示收录。
//
// cutoff 是回溯窗口的起点。mtime 早于它、靠 ctime/创建时间才被遍历放行的文件，必须攒够
// 时间戳篡改迹象分才收录：包管理器解包普遍造成 mtime << ctime，不设门槛的话每次系统更新
// 后整个 /usr/bin 都会涌进时间线，把真信号淹掉。
func ScoreTimelineFile(path string, info os.FileInfo, now, cutoff time.Time, hashCache map[string]string) (model.FileTimelineItem, bool) {
	return scoreTimelineFile(path, info, now, cutoff, hashCache, nil)
}

func scoreTimelineFile(path string, info os.FileInfo, now, cutoff time.Time, hashCache map[string]string, pkgOwnedEtc map[string]bool) (model.FileTimelineItem, bool) {
	mode := info.Mode()
	if !mode.IsRegular() {
		return model.FileTimelineItem{}, false
	}
	name := info.Name()
	lname := strings.ToLower(name)
	ext := strings.ToLower(filepath.Ext(name))
	lpath := strings.ToLower(path)
	stdBinPath := isSystemBinPath(lpath)
	pkgManaged := stdBinPath || (pkgOwnedEtc != nil && (pkgOwnedEtc[filepath.Clean(path)] || pkgOwnedEtc[filepath.ToSlash(filepath.Clean(path))]))

	// 时间戳判据先跑：它只读已缓存的 stat 结果，不产生 IO，却能让 mtime 造假的文件在做
	// 熵计算和哈希这些重活之前就被筛掉。
	times := StatTimes(info)
	tsScore, tsReasons, modUntrusted := timestompSignals(times, now, pkgManaged)
	staleMod := info.ModTime().Before(cutoff)
	if staleMod && !modUntrusted {
		// mtime 说这文件很旧，且没有任何理由不信 mtime → 它确实不属于本次回溯窗口。
		// 反之若 mtime 已被判定不可信，就不能让它把文件挡在时间线之外。
		return model.FileTimelineItem{}, false
	}

	isScript := TimelineScriptExt[ext]
	isExec := TimelineExecExt[ext]
	temp := shared.InTempDir(path)
	hidden := strings.HasPrefix(name, ".")
	execBit := mode&0o111 != 0
	stdBin := stdBinPath
	nameKw, kwHit := shared.MatchAny(lname, timelineNameKeywords)
	minerKw, minerHit := shared.MatchAny(lname, shared.MinerNames)
	staged, _ := shared.StagedDataFile(path)

	// ELF/PE 头探测：无可执行后缀但实为二进制的伪装载荷（仅对临时目录/可执行位文件做，省 IO）。
	// .tmp/.dat/.part 等是安装器/下载器/运行时的「暂存」扩展名，本就常装二进制（Inno Setup 的
	// _setup64.tmp 等），不算伪装，跳过以免海量安装器误报。
	stagingExt := ext == ".tmp" || ext == ".dat" || ext == ".part" || ext == ".crdownload" || ext == ".partial"
	binHeader := false
	if !isScript && !isExec && !stagingExt && (temp || execBit) {
		if head := shared.ReadHead(path, 4); len(head) >= 4 {
			elf := head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F'
			mz := head[0] == 'M' && head[1] == 'Z'
			binHeader = elf || mz
		}
	}
	disguise := shared.DisguisedExecutable(path, ext) // 无害扩展名实为 PE/ELF
	if disguise {
		binHeader = true
	}

	// 收录条件：够「可疑」才入列，否则系统正常运行会产生海量近期文件（日志 / 缓存）造成噪音。
	// 时间戳强证据（未来时间、纪元值、ctime 逆序）无法用搬运或解包解释，这种文件无论
	// 什么类型都要看——正常业务不会去伪造自己文件的时间戳。
	worthy := isScript || isExec || binHeader || disguise || kwHit || minerHit || stdBin || staged ||
		(execBit && (temp || hidden)) || tsScore >= timestompStrongScore
	if !worthy {
		return model.FileTimelineItem{}, false
	}

	var r shared.RiskAccumulator
	switch {
	case isScript:
		r.Add(15, "近期落地脚本文件("+ext+")")
	case isExec || binHeader:
		r.Add(20, "近期落地可执行/库文件")
	}
	if temp && (!staged || isScript || isExec || binHeader || kwHit || minerHit) {
		// 工作站的临时目录天然充斥安装器/运行时释放的近期可执行文件，单凭「在临时目录」权重过高会海量误报；
		// 降权后，真正高危的落地（恶意命名 / 伪装文档图片扩展名 / 挖矿 / Web 目录脚本）仍由其它信号顶上。
		r.Add(25, "位于临时目录（落地载荷高发区）")
	}
	if staged {
		r.Add(5, "临时目录或 Web 根目录中的归档/备份")
	}
	webScript := isScript && isWebPath(lpath)
	if webScript {
		r.Add(45, "Web 目录近期出现脚本，疑似 Webshell 落地")
	}
	if stdBin {
		r.Add(35, "系统可执行目录中的文件近期被修改/新增，疑似二进制被替换/植入（注意系统更新亦会改动）")
	}
	if minerHit {
		r.Add(60, "文件名命中挖矿/恶意家族特征: "+minerKw)
	}
	if kwHit {
		r.Add(30, "文件名含可疑关键词: "+nameKw)
	}
	if disguise {
		r.Add(70, "伪装扩展名("+ext+")实为 PE/ELF 可执行，强载荷伪装特征")
	} else if binHeader {
		r.Add(20, "文件头为 ELF/PE 但无对应后缀，疑似伪装载荷")
	}
	// 高熵 = 加壳/加密/免杀的静态指标。仅对真二进制判定；.jar/.msi/.apk 等是压缩容器天然高熵，排除。
	if (isExec || binHeader || disguise) && !isArchiveExt(ext) && info.Size() >= 4096 {
		if ent, ok := FileEntropy(path, 512*1024); ok && ent >= 7.2 {
			r.Add(30, fmt.Sprintf("高熵 %.2f/8.0（疑似加壳/加密/免杀，静态特征命中不了的载荷常如此）", ent))
		}
	}
	if shared.IsPEExt(ext) {
		if isPE, unsigned := shared.PeUnsigned(path); isPE && unsigned {
			r.Add(12, "PE 文件无 Authenticode 数字签名")
		}
	}
	if hidden && execBit {
		r.Add(20, "隐藏的可执行文件")
	}
	// 「全局可写」是 Unix 权限概念；Windows 下 Go 按只读属性合成 mode 位，普通文件恒为 0666
	// → 该位恒置，会让每个近期文件都误加分。故仅在非 Windows 平台判定。
	if runtime.GOOS != "windows" && mode&0o002 != 0 {
		r.Add(15, "全局可写")
	}
	switch age := now.Sub(info.ModTime()); {
	case age < 0:
		// mtime 在未来，"距今多久" 没有意义；时间戳判据那边已经就此计过分。
	case age <= 24*time.Hour:
		r.Add(20, "24 小时内创建/修改")
	case age <= 72*time.Hour:
		r.Add(8, "72 小时内创建/修改")
	}

	trust, trustSrc, hasTrust := trustedTime(times)
	r.Merge(tsScore, tsReasons)
	if staleMod && hasTrust {
		r.Add(15, "修改时间落在回溯窗口("+cutoff.Format("2006-01-02")+"起)之外，是靠"+trustSrc+
			"才进入时间线的：mtime 显示的时间不可采信")
	}

	item := model.FileTimelineItem{
		Path:    path,
		Name:    name,
		Dir:     filepath.Dir(path),
		Ext:     ext,
		Size:    info.Size(),
		Owner:   FileOwner(info),
		ModTime: info.ModTime().Format("2006-01-02 15:04:05"),
		ModUnix: info.ModTime().Unix(),
		Age:     HumanAge(now.Sub(info.ModTime())),
	}
	// 只在 mtime 确实与改不动的时间戳矛盾时置位：形态类特征（亚秒位归零）tar 解包也会有，
	// 拿它去标红会让界面上的告警失去意义。
	if modUntrusted && hasTrust {
		item.Timestomp = true
		item.TrustTime = trust.Format("2006-01-02 15:04:05")
		item.TrustUnix = trust.Unix()
		item.TrustSource = trustSrc
	}
	if info.Size() > 0 && info.Size() <= timelineHashMaxSize {
		item.SHA256 = shared.SHA256File(path, hashCache)
	}
	item.RiskLevel, item.RiskScore, item.RiskReasons = r.Result()
	// 解包和构建产物也会叠加弱信号；时间线保留证据与可信排序，但高危须有更明确的指标。
	clearTimestampAnomaly := epochLike(times.Mod) || times.Mod.After(now.Add(timestompClockSkew)) ||
		(plausible(times.Mod) && plausible(times.Change) && times.Mod.Sub(times.Change) > timestompInverseGap)
	if (runtime.GOOS == "linux" || runtime.GOOS == "windows") && item.RiskLevel == model.RiskHigh && !disguise && !webScript && !minerHit && !clearTimestampAnomaly {
		item.SetEvidenceScore(item.RiskScore)
		item.RiskScore = shared.RiskHighMin - 1
		item.RiskLevel = shared.LevelFromScore(item.RiskScore)
	}
	return item, true
}

// isSystemBinPath 判断路径是否位于系统标准可执行目录（这里近期变动 = 可能被替换/植入）。
func isSystemBinPath(lpath string) bool {
	for _, d := range []string{
		"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/", "/usr/local/sbin/",
	} {
		if strings.HasPrefix(lpath, d) {
			return true
		}
	}
	return false
}

// isWebPath 判断路径是否落在常见 Web 站点目录（用于 Webshell 落地加权）。
func isWebPath(lpath string) bool {
	for _, w := range []string{"/www", "wwwroot", "/htdocs", "/webapps", "nginx/html", "/var/www", "inetpub"} {
		if strings.Contains(lpath, w) {
			return true
		}
	}
	return false
}

// isArchiveExt 压缩/容器类后缀（zip/jar/msi/apk 等）——内容天然高熵，不应据此判加壳。
func isArchiveExt(ext string) bool {
	switch ext {
	case ".jar", ".msi", ".apk", ".zip", ".7z", ".gz", ".rar", ".xz", ".bz2", ".cab", ".zst":
		return true
	}
	return false
}

// fileEntropy 计算文件前 maxBytes 字节的 Shannon 熵（0–8）。高熵(>7.2)是加壳/加密/免杀的静态指标。
func FileEntropy(path string, maxBytes int) (float64, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	buf := make([]byte, maxBytes)
	n, _ := io.ReadFull(f, buf) // 文件不足 maxBytes 时 n 为实际读到的字节数
	if n <= 0 {
		return 0, false
	}
	var counts [256]int
	for _, b := range buf[:n] {
		counts[b]++
	}
	var e float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / float64(n)
		e -= p * math.Log2(p)
	}
	return e, true
}

// humanDuration 把时长格式化为「N 分钟 / N 小时 / N 天」，不含相对时态。
// 供「比 ctime 早 N 天」这类描述复用——那里套 humanAge 会写出「早 N 天前」的病句。
func HumanDuration(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	switch {
	case d < time.Hour:
		m := int(d.Minutes())
		if m < 1 {
			m = 1
		}
		return shared.Itoa(m) + " 分钟"
	case d < 24*time.Hour:
		return shared.Itoa(int(d.Hours())) + " 小时"
	default:
		return shared.Itoa(int(d.Hours()/24)) + " 天"
	}
}

// humanAge 把时长格式化为「N 分钟前 / N 小时前 / N 天前」。
// 负数表示时间戳位于未来——文件系统不会写出这种时间戳，但被篡改的会，不能显示成「N 分钟前」。
func HumanAge(d time.Duration) string {
	if d < 0 {
		return HumanDuration(d) + "后（未来时间，疑似被篡改）"
	}
	return HumanDuration(d) + "前"
}
