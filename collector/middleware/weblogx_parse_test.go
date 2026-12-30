package middleware

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"guardian/collector/shared"
	"guardian/model"
)

// writeLog 在临时目录里落一个日志文件，返回其路径。
func writeLog(t *testing.T, dir, name string, lines ...string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("写入 %s 失败: %v", p, err)
	}
	return p
}

// testSpec 一个最小可用的扫描规格，测试各自改动需要的字段。
func testSpec(paths []string) logScanSpec {
	return logScanSpec{
		Paths:      paths,
		Signatures: []string{"eval(", "冰蝎"},
		Channel:    "test",
		Category:   "测试",
		BaseScore:  35,
		BaseReason: "命中: ",
		PerFile:    30,
		Total:      200,
		MaxFiles:   80,
	}
}

func TestScanLogSignaturesHitAndMiss(t *testing.T) {
	dir := t.TempDir()
	p := writeLog(t, dir, "error.log",
		"2026-08-27 10:00:00 [notice] worker process started",
		"2026-08-27 10:00:01 [error] PHP Warning: eval() failed in /var/www/x.php on line 3",
		"2026-08-27 10:00:02 [error] connect() failed (111: Connection refused)",
		"2026-08-27 10:00:03 [error] 冰蝎 client handshake",
	)

	got := scanLogSignatures(testSpec([]string{p}))
	if len(got) != 2 {
		t.Fatalf("命中数 = %d，期望 2（eval + 冰蝎）；结果: %+v", len(got), got)
	}
	for _, it := range got {
		if it.Channel != "test" || it.Category != "测试" {
			t.Errorf("Channel/Category 未按规格填充: %+v", it)
		}
		if !strings.Contains(it.Detail, "[error.log]") {
			t.Errorf("Detail 缺少文件名前缀: %q", it.Detail)
		}
		if it.RiskScore < 35 {
			t.Errorf("基础分未计入: %d", it.RiskScore)
		}
	}
	if !strings.Contains(got[1].Detail, "冰蝎") {
		t.Errorf("中文特征行的证据丢失: %q", got[1].Detail)
	}
}

func TestScanLogSignaturesTruncatesChineseSafely(t *testing.T) {
	// 中文日志是常态——特征表里就有「冰蝎」「哥斯拉」。证据行按字节切会落在 UTF-8
	// 多字节序列中间，产出的无效字节进 JSON 报告后变成替换字符，行末尾恰好烂掉一截；
	// 而攻击痕迹通常就在行尾（被执行的命令、被访问的路径），烂的正是最该看的部分。
	dir := t.TempDir()
	line := "2026-08-27 10:00:03 [error] 冰蝎 " + strings.Repeat("客户端连接来自内网主机", 40) + " /执行/命令"
	p := writeLog(t, dir, "cn.log", line)

	got := scanLogSignatures(testSpec([]string{p}))
	if len(got) != 1 {
		t.Fatalf("命中数 = %d，期望 1", len(got))
	}
	d := got[0].Detail
	if !utf8.ValidString(d) {
		t.Errorf("截断后的证据行不是有效 UTF-8（按字节切的症状）: %q", d)
	}
	if strings.ContainsRune(d, utf8.RuneError) {
		t.Errorf("截断后的证据行含替换字符 U+FFFD: %q", d)
	}
	// 确认这个用例真的走到了截断分支，否则断言等于空转。
	if !strings.HasSuffix(d, "…") {
		t.Fatalf("用例未触发截断（行长 %d rune），断言无效", utf8.RuneCountInString(line))
	}
}

func TestTruncate(t *testing.T) {
	if got := shared.Truncate("abc", 10); got != "abc" {
		t.Errorf("短串应原样返回，实际 %q", got)
	}
	// 每个汉字 3 字节：len("一二三四五") = 15 > 4，会进入截断分支。
	// 按字节切会切在第二个汉字中间。
	got := shared.Truncate("一二三四五", 4)
	if !utf8.ValidString(got) {
		t.Errorf("截断结果不是有效 UTF-8: %q (% x)", got, got)
	}
	if want := "一二三四…"; got != want {
		t.Errorf("truncate = %q，期望 %q", got, want)
	}
}

func TestScanLogSignaturesLongLineDoesNotKillFile(t *testing.T) {
	// 这条守的是 sc.Buffer 那行。中间件异常栈单行可以有几百 KB，
	// bufio.Scanner 默认 64KB 上限会直接判 ErrTooLong 停止扫描——
	// 那不是漏掉这一行，是这一行之后的整个文件都不再被看。
	dir := t.TempDir()
	long := "at com.example.Foo.bar(" + strings.Repeat("x", 200*1024) + ")"
	p := writeLog(t, dir, "catalina.log",
		"normal startup line",
		long,
		"2026-08-27 10:00:05 eval( in payload",
	)

	got := scanLogSignatures(testSpec([]string{p}))
	if len(got) != 1 {
		t.Fatalf("超长行之后的命中数 = %d，期望 1——超长行把后续内容挡住了", len(got))
	}
}

func TestScanLogSignaturesPerFileAndTotalLimits(t *testing.T) {
	dir := t.TempDir()
	var lines []string
	for i := 0; i < 50; i++ {
		lines = append(lines, "eval( hit")
	}
	p1 := writeLog(t, dir, "a.log", lines...)
	p2 := writeLog(t, dir, "b.log", lines...)

	spec := testSpec([]string{p1, p2})
	spec.PerFile = 5
	spec.Total = 100
	if got := scanLogSignatures(spec); len(got) != 10 {
		t.Errorf("PerFile=5 两个文件应得 10 条，实际 %d", len(got))
	}

	spec.Total = 7
	if got := scanLogSignatures(spec); len(got) != 7 {
		t.Errorf("Total=7 应截到 7 条，实际 %d", len(got))
	}

	// 上限为 0 时不扫，避免调用方漏填字段却静默产出 0 条被当成「本机干净」。
	spec.PerFile, spec.Total = 0, 0
	if got := scanLogSignatures(spec); got != nil {
		t.Errorf("上限为 0 时应返回 nil，实际 %d 条", len(got))
	}
}

func TestScanLogSignaturesExtraScore(t *testing.T) {
	dir := t.TempDir()
	p := writeLog(t, dir, "error.log",
		"[error] PHP Warning: eval() error in /var/www/ok.php",
		"[error] PHP Warning: eval() error in ../../../tmp/payload.php",
	)
	spec := testSpec([]string{p})
	spec.Extra = webErrExtraScore

	got := scanLogSignatures(spec)
	if len(got) != 2 {
		t.Fatalf("命中数 = %d，期望 2", len(got))
	}
	if got[1].RiskScore <= got[0].RiskScore {
		t.Errorf("带 ../ 的那行应更高分：无痕迹 %d vs 有痕迹 %d", got[0].RiskScore, got[1].RiskScore)
	}
}

func TestScanLogSignaturesReadsGzip(t *testing.T) {
	// logrotate 压缩过的 error.log.2.gz 同样要能扫。原实现用整文件按行读，
	// 读到的是 gzip 二进制，一条也匹配不上，而报告照样正常产出。
	dir := t.TempDir()
	p := filepath.Join(dir, "error.log.2.gz")
	f, err := os.Create(p)
	if err != nil {
		t.Fatalf("建 gz 文件失败: %v", err)
	}
	zw := gzip.NewWriter(f)
	if _, err := zw.Write([]byte("[error] eval( in rotated log\n")); err != nil {
		t.Fatalf("写 gz 失败: %v", err)
	}
	zw.Close()
	f.Close()

	if got := scanLogSignatures(testSpec([]string{p})); len(got) != 1 {
		t.Errorf("压缩日志命中数 = %d，期望 1", len(got))
	}
}

func TestScanLogSignaturesMissingFileIsSkipped(t *testing.T) {
	dir := t.TempDir()
	p := writeLog(t, dir, "real.log", "eval( hit")
	paths := []string{filepath.Join(dir, "nope.log"), p, filepath.Join(dir, "also-nope.log")}
	if got := scanLogSignatures(testSpec(paths)); len(got) != 1 {
		t.Errorf("不存在的路径应被跳过而非中断扫描，实际命中 %d 条", len(got))
	}
}

func TestScanLogSignaturesDeduplicatesSymlinkedLogs(t *testing.T) {
	dir := t.TempDir()
	discovered := writeLog(t, dir, "discovered.log", "eval( once")
	fallback := filepath.Join(dir, "fallback.log")
	if err := os.Symlink(filepath.Base(discovered), fallback); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create symlink: %v", err)
		}
		t.Fatal(err)
	}
	distinct := writeLog(t, dir, "distinct.log", "eval( distinct")
	tracker := model.NewSourceTracker()
	spec := testSpec([]string{discovered, fallback, distinct})
	spec.MaxFiles = 2
	spec.Scope = tracker.Scope(model.DimLogAudit, PartServerLog)
	got := scanLogSignatures(spec)
	if len(got) != 2 || !strings.Contains(got[0].Detail, "[discovered.log]") || !strings.Contains(got[1].Detail, "[distinct.log]") {
		t.Fatalf("expected one scan per underlying file in input order, got %+v", got)
	}
	assertMiddlewareLogStatuses(t, tracker, map[string]model.SourceState{discovered: model.SourceRead, distinct: model.SourceRead})
}

func TestPickRecentLogs(t *testing.T) {
	dir := t.TempDir()
	old := writeLog(t, dir, "old.log", "x")
	mid := writeLog(t, dir, "mid.log", "x")
	newest := writeLog(t, dir, "new.log", "x")
	base := time.Now()
	for p, age := range map[string]time.Duration{
		old:    300 * 24 * time.Hour,
		mid:    10 * 24 * time.Hour,
		newest: time.Hour,
	} {
		mt := base.Add(-age)
		if err := os.Chtimes(p, mt, mt); err != nil {
			t.Fatalf("设置 %s 时间失败: %v", p, err)
		}
	}

	// 不超量时原样返回，且不因 Stat 失败丢掉清单里不存在的路径。
	ghost := filepath.Join(dir, "ghost.log")
	in := []string{ghost, old, mid, newest}
	if got := pickRecentLogs(in, 10); len(got) != 4 || got[0] != ghost {
		t.Errorf("不超量时应原样返回（含不存在的路径），实际 %v", got)
	}
	if got := pickRecentLogs(in, 0); len(got) != 4 {
		t.Errorf("n<=0 表示不限，应原样返回，实际 %d 条", len(got))
	}

	// 超量时按 mtime 倒序取最新的：本次事件的痕迹在最近写过的日志里。
	got := pickRecentLogs(in, 2)
	if len(got) != 2 {
		t.Fatalf("超量时应截到 2 条，实际 %d", len(got))
	}
	if got[0] != newest || got[1] != mid {
		t.Errorf("应按 mtime 倒序取 new+mid，实际 %v", got)
	}
}

func TestExpandLogGlobs(t *testing.T) {
	dir := t.TempDir()
	writeLog(t, dir, "error.log", "x")
	writeLog(t, dir, "error_8080.log", "x")
	writeLog(t, dir, "access.log", "x")
	sub := filepath.Join(dir, "Tomcat 9.0")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	writeLog(t, sub, "catalina.2026-08-27.log", "x")

	got := expandLogGlobs([]string{
		filepath.Join(dir, "*error*.log"),
		filepath.Join(dir, "Tomcat*", "catalina.*.log"), // 带版本号的目录必须能展开
		filepath.Join(dir, "error.log"),                 // 与通配结果重复，应被去重
		filepath.Join(dir, "does-not-exist.log"),        // 无通配的原样保留
	})

	var names []string
	for _, p := range got {
		names = append(names, filepath.Base(p))
	}
	joined := strings.Join(names, ",")
	for _, want := range []string{"error.log", "error_8080.log", "catalina.2026-08-27.log", "does-not-exist.log"} {
		if !strings.Contains(joined, want) {
			t.Errorf("缺少 %s；实际 %v", want, names)
		}
	}
	if strings.Contains(joined, "access.log") {
		t.Errorf("access.log 不该被 *error*.log 命中；实际 %v", names)
	}
	if n := strings.Count(joined, "error.log,") + strings.Count(joined, "error.log")%2; strings.Count(joined, "error.log") > 2 {
		t.Errorf("error.log 未去重（出现 %d 次）；实际 %v", n, names)
	}
}

func TestDedupPathsKeepsOrder(t *testing.T) {
	got := shared.DedupPaths(
		[]string{"/var/log/nginx/error.log", "", "/var/log/nginx/error.log"},
		[]string{"/var/log/nginx/./error.log", "/var/log/apache2/error.log"},
	)
	if len(got) != 2 {
		t.Fatalf("去重后应剩 2 条（Clean 后同路径算一个），实际 %v", got)
	}
	if got[0] != "/var/log/nginx/error.log" {
		t.Errorf("固定路径应排在前面，实际 %v", got)
	}
}

func TestPathKeyCaseSensitivity(t *testing.T) {
	// Linux 上 error.log 与 Error.log 是磁盘上两个不同的文件，都可能是真日志；
	// 一律 ToLower 会静默丢掉其中一条证据线。Windows / macOS 反过来——同一个文件
	// 以不同大小写出现是常态，区分大小写会把它扫两遍、报两条重复证据。
	a, b := shared.PathKey("/var/log/nginx/error.log"), shared.PathKey("/var/log/nginx/Error.log")
	if runtime.GOOS == "linux" {
		if a == b {
			t.Errorf("Linux 上大小写不同应是不同键，实际都是 %q", a)
		}
	} else if a != b {
		t.Errorf("%s 上大小写不同应归一到同一个键，实际 %q vs %q", runtime.GOOS, a, b)
	}
}

func TestSignatureTablesAreLowercase(t *testing.T) {
	// scanLogSignatures 匹配前把整行 ToLower 了，表里留任何大写字符的条目
	// 都永远命中不了——而症状与「本机确实没有这个痕迹」完全一致，查不出来。
	for name, table := range map[string][]string{
		"webErrSignatures":     webErrSignatures,
		"middlewareSignatures": middlewareSignatures,
	} {
		for _, s := range table {
			if s == "" {
				t.Errorf("%s 含空串，会命中每一行", name)
				continue
			}
			if s != strings.ToLower(s) {
				t.Errorf("%s 里 %q 含大写字符，永远匹配不到", name, s)
			}
		}
	}
}

// TestSignatureTablesRejectBenignLines 是这两张表的误报防线。
//
// 表里原先有 java.lang.reflect、fastjson、log4j、failed to open stream、../ 这类特征，
// 它们出现在攻击痕迹里，但更是每台机器的日常：任何 Spring 应用报错时栈里必有
// java.lang.reflect.Method.invoke。这个测试把那些日常行摆在这里——谁再往表里加
// 一条会命中它们的特征，这里立刻变红。
func TestSignatureTablesRejectBenignLines(t *testing.T) {
	benignWeb := []string{
		`2026/08/27 10:00:01 [error] 1234#0: *5 open() "/var/www/html/favicon.ico" failed (2: No such file or directory)`,
		`PHP Warning:  require_once(../inc/config.php): Failed to open stream: No such file or directory in /var/www/index.php on line 2`,
		`PHP Warning:  session_start(): open(/tmp/sess_abc123, O_RDWR) failed: Permission denied`,
		`PHP Notice:  Undefined index: page in /var/www/html/list.php on line 88`,
		`[Wed Aug 27 10:00:00 2026] [error] [client 10.0.0.5] File does not exist: /var/www/html/robots.txt`,
		`PHP Fatal error:  Uncaught PDOException: SQLSTATE[42000]: Syntax error or access violation`,
		`PHP Warning:  preg_replace(): Unknown modifier 'z' in /var/www/html/fmt.php on line 12`,
		`PHP Warning:  move_uploaded_file(): Unable to move uploaded file to /var/www/uploads/a.png`,
	}
	benignMiddleware := []string{
		`at java.lang.reflect.Method.invoke(Method.java:498)`,
		`at org.springframework.web.method.support.InvocableHandlerMethod.doInvoke(InvocableHandlerMethod.java:205)`,
		`com.alibaba.fastjson.JSONException: syntax error, expect {, actual EOF, pos 0`,
		`at org.apache.logging.log4j.core.Logger.log(Logger.java:161)`,
		`org.apache.ibatis.exceptions.PersistenceException: Error querying database`,
		`freemarker.core.InvalidReferenceException: The following has evaluated to null: "user.name"`,
		`at org.springframework.cglib.proxy.MethodProxy.invoke(MethodProxy.java:218)`,
		`javax.naming.NameNotFoundException: Name [jdbc/mydb] is not bound in this Context`,
		`INFO  o.a.c.c.StandardService - Starting service [Catalina]`,
		`com.fasterxml.jackson.databind.exc.MismatchedInputException: Cannot deserialize value of type int`,
	}

	for _, line := range benignWeb {
		if hit, ok := shared.MatchAny(strings.ToLower(line), webErrSignatures); ok {
			t.Errorf("webErrSignatures 误报特征 %q\n  日常行: %s", hit, line)
		}
	}
	for _, line := range benignMiddleware {
		if hit, ok := shared.MatchAny(strings.ToLower(line), middlewareSignatures); ok {
			t.Errorf("middlewareSignatures 误报特征 %q\n  日常行: %s", hit, line)
		}
	}
}

// TestSignatureTablesCatchAttackLines 是另一半：删噪音不能把真痕迹一起删掉。
func TestSignatureTablesCatchAttackLines(t *testing.T) {
	attackWeb := []string{
		`PHP Warning:  eval()'d code on line 1 in /var/www/html/upload/x.php`,
		`PHP Warning:  base64_decode(): Passing null to parameter #1 in /var/www/html/.x.php`,
		`PHP Warning:  shell_exec() has been disabled for security reasons in /var/www/html/s.php`,
		`PHP Fatal error:  Call to undefined function system() in /tmp/.a.php`,
		`ModSecurity: Access denied with code 403 (phase 2). Matched "Operator Rx" against "ARGS:cmd"`,
		`PHP Warning:  Cannot modify header information, allow_url_include is enabled`,
		`[error] client sent query with union select 1,2,3 from information_schema.tables`,
		`PHP Warning:  preg_replace(): The /e modifier is no longer supported in /var/www/x.php`,
	}
	attackMiddleware := []string{
		`javax.naming.CommunicationException: Failed to retrieve RMIServer stub: ${jndi:ldap://45.61.136.11:1389/a}`,
		`java.io.IOException: Cannot run program "whoami": at java.lang.Runtime.exec(Runtime.java:347)`,
		`java.lang.ClassCastException: at org.apache.commons.collections.functors.InvokerTransformer.transform`,
		`Exception: at java.lang.ClassLoader.defineClass(ClassLoader.java:756) injecting filter`,
		`ognl.OgnlException: target is null for setProperty(null, "value", [Ljava.lang.String;)`,
		`WARN  behinder shell request from 45.61.136.11`,
		`ERROR 哥斯拉 payload decrypt failed`,
		`at com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl.defineTransletClasses`,
	}

	for _, line := range attackWeb {
		if _, ok := shared.MatchAny(strings.ToLower(line), webErrSignatures); !ok {
			t.Errorf("webErrSignatures 漏掉攻击行: %s", line)
		}
	}
	for _, line := range attackMiddleware {
		if _, ok := shared.MatchAny(strings.ToLower(line), middlewareSignatures); !ok {
			t.Errorf("middlewareSignatures 漏掉攻击行: %s", line)
		}
	}
}

func TestWebErrExtraScore(t *testing.T) {
	for _, line := range []string{
		"php warning: eval() in ../../../tmp/x.php",
		`php warning: include(..\..\win.ini) failed`,
		"eval() code writing to /dev/shm/.x",
		"eval() reading php://input",
	} {
		if s, _ := webErrExtraScore(line); s <= 0 {
			t.Errorf("应加权但未加权: %s", line)
		}
	}
	for _, line := range []string{
		"php warning: eval() in /var/www/html/index.php",
		"modsecurity: access denied with code 403",
	} {
		if s, _ := webErrExtraScore(line); s != 0 {
			t.Errorf("不应加权却加了 %d 分: %s", s, line)
		}
	}
}

func TestLogSpecsShareLimits(t *testing.T) {
	// 两个平台共用同一份规格，是为了避免「Windows 上少报了」变成查不出来的差异。
	// 这里锁住构造函数确实把上限填上了：漏填会让 scanLogSignatures 直接返回 nil，
	// 症状是「这台机器没有 Web 日志痕迹」——与真的干净无法区分。
	for name, spec := range map[string]logScanSpec{
		"webError":   webErrorLogSpec([]string{"/x"}),
		"middleware": middlewareLogSpec([]string{"/x"}),
	} {
		if spec.PerFile <= 0 || spec.Total <= 0 || spec.MaxFiles <= 0 {
			t.Errorf("%s 规格上限未填满: PerFile=%d Total=%d MaxFiles=%d",
				name, spec.PerFile, spec.Total, spec.MaxFiles)
		}
		if spec.BaseScore <= 0 || spec.BaseReason == "" || spec.Channel == "" || spec.Category == "" {
			t.Errorf("%s 规格缺少上报字段: %+v", name, spec)
		}
		if len(spec.Signatures) == 0 {
			t.Errorf("%s 规格没有特征表", name)
		}
	}
}
