package middleware

import (
	"bufio"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// 本文件是 Web / 中间件日志攻击痕迹的判据层，不带平台标签、也不决定去哪里找日志文件。
//
// 双平台的差别几乎全在路径与文件命名上（Linux 是 /var/log/nginx/error.log 和
// catalina.out，Windows 是 inetsrv 的 HTTPERR 和 catalina.<日期>.log），判据本身
// 一模一样：一条 java.lang.reflect 的反射调用栈、一句 base64_decode 的报错，
// 在哪个系统上都是同样的可疑。把它们分开，路径清单错了只影响一个平台的覆盖面，
// 不会顺手把判据也改歪。

// 两张特征表都只放「正常运行不会写出来」的字样，小写匹配。
//
// 这条线划在哪里决定了整个检测项能不能活下来。原来的表里有 failed to open stream、
// ../、/tmp/、java.lang.reflect、fastjson、log4j 这类特征——它们确实出现在攻击痕迹里，
// 但更是每台机器的日常：PHP include 相对路径失败、session 写 /tmp、任何 Spring 应用
// 报错时栈里必有 java.lang.reflect.Method.invoke、用了 fastjson 的应用解析失败时栈里
// 必有 com.alibaba.fastjson。这些特征按 35/40 分上报，等于每台正常机器都稳定产出
// 几十条 medium——第一天就会被当成噪音整条关掉，真痕迹跟着一起被关。
//
// 所以库名、框架名、反射调用、序列化字样全部剔除。要抓反序列化攻击靠的是攻击链
// 特有的类名（CommonsCollections、TemplatesImpl），不是「这个应用用了 fastjson」。

// webErrSignatures error.log 中的攻击/Webshell 痕迹特征。
var webErrSignatures = []string{
	// 代码执行函数出现在报错里，说明那段代码真的被执行了。
	// 生产环境 display_errors 关着，这些字样进 error.log 本身就不正常。
	"eval(", "base64_decode", "assert(", "shell_exec", "passthru",
	"system(", "proc_open", "popen(", "call_user_func",
	// preg_replace 的 /e 代码执行：PHP 报的原话是「The /e modifier is no longer supported」。
	// 写成 "/e modifier" 而不是 "preg_replace"——后者会命中每一条正则警告。
	"/e modifier",
	// 试图 include 远程文件 / 探测函数禁用名单
	"allow_url_include", "disable_functions",
	// WAF 拦下过东西。这是好信号：有攻击，且被挡住了。
	"modsecurity", "mod_security",
	// 注入与截断的载荷形态（载荷本身，不是数据库的错误回显——
	// 后者「你的 SQL 语法有错」业务 bug 也会产生，靠 access.log 那侧覆盖）
	"union select", "union+select", "information_schema", "%00",
	// Webshell 家族与管理工具名
	"webshell", "c99shell", "r57shell", "antsword", "冰蝎", "哥斯拉",
}

// middlewareSignatures 中间件日志里的高危执行/内存马痕迹。
var middlewareSignatures = []string{
	// —— 工具与内存马家族名。正常日志里不会出现这些字样 ——
	"godzilla", "behinder", "冰蝎", "哥斯拉", "suo5", "antsword",
	"webshell", "regeorg", "neoreg", "javaagent-shell",
	// —— 攻击链特有的类名与 payload 形态 ——
	// jndi 写成带协议的形态：裸 "jndi:" 会命中正常的 JNDI 数据源配置报错。
	"${jndi", "jndi:ldap", "jndi:rmi", "jndi:dns", "jndi:iiop",
	"ysoserial", "commonscollections", "templatesimpl",
	"org.apache.commons.collections.functors",
	"java.rmi.server.unicastremoteobject", "javax.management.badattributevalueexpexception",
	// OGNL / SpEL 注入的表达式形态（是 payload 的写法，不是「用了 OGNL」）
	"ognl.ognlexception", "@java.lang.runtime@", "t(java.lang.runtime)",
	"#_memberaccess", "#context[", "new javax.script.scriptenginemanager",
	// —— 执行动作本身：栈里出现这两个类说明中间件在起子进程 ——
	// 写全限定名，"processbuilder" 三个字在任何用它的正常业务栈里都有。
	"java.lang.runtime.exec", "java.lang.processbuilder.start",
	// 内存马注入的核心手法：往运行中的 JVM 里塞字节码。
	// 写全限定名而不是裸 defineclass——CGLIB / Javassist 做动态代理时栈里也有那个词。
	"java.lang.classloader.defineclass", "instrument.instrumentation",
	"org.apache.catalina.core.applicationfilterconfig", "addfilterdef",
}

// logScanSpec 一类日志的扫描规格：Paths 由平台侧发现，其余是判据。
type logScanSpec struct {
	Paths      []string
	Signatures []string
	Channel    string // EventLogItem.Channel，Web 端按它分组
	Category   string // 中文类别名
	BaseScore  int    // 命中特征的基础分
	BaseReason string // 基础分的理由前缀，后面接命中的特征串
	PerFile    int    // 单个文件最多报几条
	Total      int    // 本次扫描最多报几条
	MaxFiles   int    // 最多打开几个文件（超出时按 mtime 倒序取最新的）
	MaxBytes   int64
	Cutoff     time.Time
	Scope      model.SourceScope

	// Extra 可选的加权判据（nil 表示没有）。命中特征之后再看一眼整行，
	// 用于把「报错里提到了 /tmp/」和「报错里在 eval」区分开。
	Extra func(lowerLine string) (int, string)
	Match func(line string) (string, bool)
}

const serverLogMaxBytes = 64 << 20

func boundedServerLog(rc io.Reader, maxBytes int64) (*bufio.Scanner, func() bool, error) {
	tail := false
	reader := &io.LimitedReader{R: rc, N: maxBytes}
	var input io.Reader = reader
	var probed, overflow bool
	if f, ok := rc.(*os.File); ok {
		info, err := f.Stat()
		if err != nil {
			return nil, nil, err
		}
		if info.Mode().IsRegular() && info.Size() > maxBytes {
			tail = true
			if _, err := f.Seek(info.Size()-maxBytes-1, io.SeekStart); err != nil {
				return nil, nil, err
			}
			var prev [1]byte
			if _, err := io.ReadFull(f, prev[:]); err != nil {
				return nil, nil, err
			}
			if prev[0] != '\n' {
				buffered := bufio.NewReader(reader)
				for {
					_, err := buffered.ReadSlice('\n')
					if errors.Is(err, bufio.ErrBufferFull) {
						continue
					}
					if err != nil && err != io.EOF {
						return nil, nil, err
					}
					break
				}
				input = buffered
			}
		}
	}
	sc := bufio.NewScanner(input)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	sc.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if atEOF && reader.N == 0 {
			if !probed {
				probed = true
				var next [1]byte
				n, err := io.ReadFull(rc, next[:])
				if err != nil && err != io.EOF {
					return 0, nil, err
				}
				overflow = n > 0
			}
			if overflow {
				advance, token, err := bufio.ScanLines(data, false)
				if advance == 0 && err == nil {
					return 0, nil, bufio.ErrFinalToken
				}
				return advance, token, err
			}
		}
		return bufio.ScanLines(data, atEOF)
	})
	return sc, func() bool { return tail || overflow }, nil
}

// scanLogSignatures 按规格扫一批日志文件，返回命中的证据行。
//
// 流式读而不是先把文件读进内存：这里要扫的是 catalina.out 这类文件，它由 shell
// 重定向产生、不参与 logrotate，跑满几个月到 GB 级很常见。原先的做法是整文件读进
// []string 再逐行匹配，即使单文件上限只有 30 条也已经把整个文件吃进内存了——
// 应急工具在生产机上把内存打满，比少报几条痕迹严重得多。
//
// 命中上限后直接 break 出这个文件：证据是给人看的，同一个文件里第 31 条 eval(
// 报错不会改变结论，而继续扫完 GB 级文件只是白等。
func scanLogSignatures(spec logScanSpec) []model.EventLogItem {
	if spec.PerFile <= 0 || spec.Total <= 0 {
		return nil
	}
	var out []model.EventLogItem
	total := 0
	maxBytes := spec.MaxBytes
	if maxBytes <= 0 {
		maxBytes = serverLogMaxBytes
	}
	for _, path := range selectWebLogFiles(spec.Paths, spec.MaxFiles, spec.Cutoff, spec.Scope, spec.Channel) {
		if total >= spec.Total {
			spec.Scope.HitLimit(spec.Channel, total, "日志风险条目达到上报上限")
			break
		}
		rc, err := openWebLog(path)
		if err != nil {
			recordWebLogError(spec.Scope, path, 0, err)
			continue
		}
		perFile, lines := 0, 0
		var logTime time.Time
		canBeTrace := strings.EqualFold(filepath.Ext(path), ".xml")
		isTrace := false
		var traceMatch *model.EventLogItem
		limited := false
		sc, byteLimited, err := boundedServerLog(rc, maxBytes)
		if err != nil {
			recordWebLogError(spec.Scope, path, 0, err)
			rc.Close()
			continue
		}
		for sc.Scan() {
			if spec.Match != nil && (shared.ScanAborted() || lines >= weblogMaxLinesPerFile) || perFile >= spec.PerFile || total >= spec.Total {
				limited = true
				break
			}
			lines++
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			if canBeTrace && !isTrace {
				isTrace = iisFailedRequestRoot.MatchString(strings.TrimPrefix(line, "\ufeff"))
			}
			if spec.Match != nil {
				if t := javaMiddlewareLogTime(line); !t.IsZero() {
					logTime = t
				}
				if !spec.Cutoff.IsZero() && !logTime.IsZero() && logTime.Before(spec.Cutoff) {
					continue
				}
			} else if !spec.Cutoff.IsZero() {
				if t := webServerLogTime(line); !t.IsZero() {
					logTime = t
				}
				if logTime.IsZero() || logTime.Before(spec.Cutoff) {
					continue
				}
			}
			low := strings.ToLower(line)
			var hit string
			var ok bool
			if spec.Match != nil {
				hit, ok = spec.Match(line)
			} else {
				hit, ok = shared.MatchAny(low, spec.Signatures)
			}
			if !ok {
				continue
			}
			var r shared.RiskAccumulator
			r.Add(spec.BaseScore, spec.BaseReason+strings.TrimSpace(hit))
			if spec.Extra != nil {
				if s, reason := spec.Extra(low); s > 0 {
					r.Add(s, reason)
				}
			}
			it := model.EventLogItem{
				Channel:  spec.Channel,
				Category: spec.Category,
				Detail:   "[" + filepath.Base(path) + "] " + shared.Truncate(line, 240),
			}
			if spec.Match != nil {
				it.Detail = "[" + path + "] " + hit
			}
			if !logTime.IsZero() {
				it.Time = logTime.Format(time.RFC3339)
			}
			it.RiskLevel, it.RiskScore, it.RiskReasons = r.Result()
			if isTrace {
				if traceMatch == nil || it.RiskScore > traceMatch.RiskScore {
					traceMatch = &it
				}
				continue
			}
			perFile++
			total++
			out = append(out, it)
		}
		if traceMatch != nil {
			perFile++
			total++
			out = append(out, *traceMatch)
		}
		switch {
		case limited && spec.Match != nil:
			spec.Scope.HitLimit(path, lines, "日志扫描中止或达到行数/命中上限")
		case limited:
			spec.Scope.HitLimit(path, perFile, "日志风险条目达到上报上限")
		case sc.Err() != nil:
			recordWebLogError(spec.Scope, path, lines, sc.Err())
		case byteLimited():
			spec.Scope.HitLimit(path, lines, "日志达到单文件读取字节上限")
		default:
			spec.Scope.Read(path, lines, "Web/中间件日志已读取")
		}
		rc.Close()
	}
	return out
}

func selectWebLogFiles(paths []string, max int, cutoff time.Time, scope model.SourceScope, source string) []string {
	var eligible []string
	seen := make(map[string]bool)
	allMissing := true
	for _, p := range shared.DedupPaths(paths) {
		key := webLogPathKey(p)
		if seen[key] {
			continue
		}
		seen[key] = true
		fi, err := os.Stat(p)
		allMissing = allMissing && os.IsNotExist(err)
		switch {
		case err != nil:
			recordWebLogError(scope, p, 0, err)
		case !fi.Mode().IsRegular():
			scope.HitLimit(p, 0, "日志路径不是常规文件")
		case cutoff.IsZero() || !fi.ModTime().Before(cutoff):
			eligible = append(eligible, p)
		}
	}
	if allMissing {
		scope.NotFound(source, "未发现日志文件")
	}
	if max > 0 && len(eligible) > max {
		scope.HitLimit(source, max, "候选日志文件共 "+shared.Itoa(len(eligible))+" 个，仅解析其中 "+shared.Itoa(max)+" 个")
	}
	return pickRecentLogs(eligible, max)
}

func webLogPathKey(path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	return shared.PathKey(path)
}

func recordWebLogError(scope model.SourceScope, path string, count int, err error) {
	if !scope.RecordFileErr(path, err, "无法读取日志文件") {
		scope.HitLimit(path, count, "日志读取未完成（格式、行长或 I/O 错误）")
	}
}

var serverLogTimePrefix = regexp.MustCompile(`^\[?(\d{4}[-/]\d\d[-/]\d\d[ T]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:\d\d)?|\d{1,2}-[A-Za-z]{3}-\d{4} \d\d:\d\d:\d\d(?:[.,]\d+)?(?: UTC)?|\d{1,2}/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d(?: [+-]\d{4})?|[A-Za-z]{3} [A-Za-z]{3} +\d{1,2} \d\d:\d\d:\d\d(?:[.,]\d+)? \d{4}|[A-Za-z]{3} \d{1,2}, \d{4} \d{1,2}:\d\d:\d\d [AP]M)`)

var serverLogSystemTime = regexp.MustCompile(`[\t ]SystemTime[\t ]*=[\t ]*"([^"]+)"`)
var iisFailedRequestRoot = regexp.MustCompile(`^<failedRequest(?:[ \t>]|$)`)

func webServerLogTime(line string) time.Time {
	m := serverLogTimePrefix.FindStringSubmatch(line)
	if m == nil {
		if strings.HasPrefix(line, "<") {
			if attr := serverLogSystemTime.FindStringSubmatch(line); attr != nil {
				if t, err := time.Parse(time.RFC3339Nano, attr[1]); err == nil {
					return t
				}
			}
		}
		return time.Time{}
	}
	for _, layout := range []string{
		time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006/01/02 15:04:05",
		"2-Jan-2006 15:04:05 MST", "2-Jan-2006 15:04:05", "2/Jan/2006:15:04:05 -0700", "2/Jan/2006:15:04:05",
		"Mon Jan 2 15:04:05 2006", "Jan 2, 2006 3:04:05 PM",
	} {
		loc := time.Local
		if strings.HasSuffix(m[1], " UTC") {
			loc = time.UTC
		}
		if t, err := time.ParseInLocation(layout, m[1], loc); err == nil {
			return t
		}
	}
	return time.Time{}
}

// ScanWebErrorLogs analyzes only the supplied error log files.
func ScanWebErrorLogs(days int, files []string) []model.EventLogItem {
	return collectWebServerLogs(days, middlewareDiscovery{}, files, nil, model.SourceScope{})
}

func collectWebServerLogs(days int, d middlewareDiscovery, errors, middleware []string, scope model.SourceScope) []model.EventLogItem {
	var cutoff time.Time
	if days = shared.EffectiveDays(days, 0); days > 0 {
		cutoff = time.Now().AddDate(0, 0, -days)
	}
	errSpec := webErrorLogSpec(shared.DedupPaths(d.errorLogs, errors))
	midSpec := middlewareLogSpec(shared.DedupPaths(d.tomcatLogs, middleware))
	errSpec.Cutoff, midSpec.Cutoff = cutoff, cutoff
	errSpec.Scope, midSpec.Scope = scope, scope
	return append(scanLogSignatures(errSpec), scanLogSignatures(midSpec)...)
}

// pickRecentLogs 按最后修改时间倒序取前 n 个文件；n<=0 或不超量时原样返回。
//
// 通配展开后文件数可能上千：Tomcat 默认不清理历史日志，跑一年就是 300 多个
// catalina.<日期>.log。不设上限的话，即使上报条数只有 150 条，那些一条都没命中的
// 文件也会被逐行读完——几 GB 的 IO 换不回任何一条证据。
//
// 按 mtime 倒序而不是按通配展开的顺序：本次事件的痕迹在最近写过的日志里。一年前
// 那条 fastjson 异常栈就算被读到也不是应急要找的东西，却会占掉上报配额。
//
// 不超量时直接返回原 slice、不做 Stat：固定路径清单里允许写不存在的文件（扫描时
// 打不开就跳过），提前 Stat 会把它们过滤掉，让「清单里有它」和「机器上有它」
// 这两件事在行为上纠缠起来。
func pickRecentLogs(paths []string, n int) []string {
	if n <= 0 || len(paths) <= n {
		return paths
	}
	type entry struct {
		path string
		mod  time.Time
	}
	list := make([]entry, 0, len(paths))
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() {
			continue
		}
		list = append(list, entry{p, fi.ModTime()})
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].mod.After(list[j].mod) })
	if len(list) > n {
		list = list[:n]
	}
	out := make([]string, 0, len(list))
	for _, e := range list {
		out = append(out, e.path)
	}
	return out
}

// webErrorLogSpec / middlewareLogSpec 是两类日志的完整判据，平台侧只需把路径递进来。
//
// 上限（PerFile / Total）也放在这里，和特征表、评分同一处：这些数字决定了报告里
// 能看到多少证据，两个平台给不同的上限会让「Windows 上少报了」变成一个查不出来的
// 差异——报告都出得来，只是其中一边在第 150 条上悄悄停了。
func webErrorLogSpec(paths []string) logScanSpec {
	return logScanSpec{
		Paths:      paths,
		Signatures: webErrSignatures,
		Channel:    "web-error",
		Category:   "Web 错误日志攻击痕迹",
		BaseScore:  35,
		BaseReason: "Web 错误日志含攻击/Webshell 痕迹: ",
		PerFile:    30,
		Total:      200,
		MaxFiles:   80,
		Extra:      webErrExtraScore,
	}
}

func middlewareLogSpec(paths []string) logScanSpec {
	return logScanSpec{
		Paths:      paths,
		Signatures: middlewareSignatures,
		Channel:    "middleware",
		Category:   "中间件日志攻击痕迹",
		BaseScore:  40,
		BaseReason: "中间件日志含高危执行/内存马痕迹: ",
		PerFile:    30,
		Total:      150,
		MaxFiles:   80,
	}
}

// webErrExtraScore 在强特征命中之后加权：看这一行是否同时带着「载荷从哪来」的痕迹。
//
// 这些路径类特征不能进主表单独上报。任何 PHP 站点的 error.log 里，include 相对路径
// 失败和 session 文件读写失败都是日常，按 35 分基础分算等于每台机器天天报——判据会
// 先失去可信度，再失去人。但 eval( 与 ../ 出现在同一行是另一回事：代码在执行，
// 且载荷来自路径穿越，那是一段完整的攻击链片段。
func webErrExtraScore(low string) (int, string) {
	for _, s := range []string{"../", `..\`, "/tmp/", "/dev/shm/", `\temp\`, "php://input"} {
		if strings.Contains(low, s) {
			return 15, "同一行还带有路径穿越/临时目录落地/输入流读取痕迹"
		}
	}
	return 0, ""
}

// expandLogGlobs 展开日志路径模式，返回去重后的路径清单（保持模式的书写顺序）。
//
// 用通配而不是「目录 + 文件名关键词」来表达路径清单，是因为要找的东西经常藏在一层
// 事先写不出名字的目录里：Tomcat 装在 `Tomcat 9.0\logs`，phpstudy 装在
// `Extensions\Nginx1.15.11\logs`，宝塔按 PHP 小版本各建一个目录。目录名猜不全，
// 但形状是稳定的。站点日志的文件名同理——access-www.log、error_8080.log、
// site1.error.log 都由管理员随手起，只认固定路径会漏掉全部 vhost。
//
// 不做 ** 跨层递归（filepath.Glob 本身也不支持）：日志目录下按日期分的子目录能有
// 上万个，递归下去在证据盘上要扫几十万个文件，换来的只是本该在固定层级的那几个。
//
// 不带通配的模式原样保留、不检查是否存在：扫描时 openWebLog 打不开就跳过，
// 在这里提前 Stat 一遍只是把同一件事做两次。
func expandLogGlobs(pats []string) []string {
	var out []string
	for _, p := range pats {
		if !strings.ContainsAny(p, "*?[") {
			out = append(out, p)
			continue
		}
		matches, _ := filepath.Glob(p)
		out = append(out, matches...)
	}
	return shared.DedupPaths(out)
}
