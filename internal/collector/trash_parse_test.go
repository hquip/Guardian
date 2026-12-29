package collector

import (
	"strings"
	"testing"
	"time"
)

// mkTrashInfo 拼一个 .trashinfo 文件的内容。
func mkTrashInfo(path, date string) []byte {
	return []byte("[Trash Info]\nPath=" + path + "\nDeletionDate=" + date + "\n")
}

// TestParseTrashInfoDecodesPath 守 URL 解码。
//
// 这是本模块最容易在现场静默失效的一处：Path 按规范是 percent-encoded，不解码则所有带
// 空格、中文、# 的路径都匹配不上判据，于是这个维度稳定报「已执行、无可疑删除」——
// 而那跟「这台机器很干净」在报告上长得一模一样。
func TestParseTrashInfoDecodesPath(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"中文目录", "/home/dev/%E5%B7%A5%E5%85%B7/fscan", "/home/dev/工具/fscan"},
		{"带空格", "/var/www/html/a%20b.php", "/var/www/html/a b.php"},
		{"带井号", "/etc/cron.d/%23evil", "/etc/cron.d/#evil"},
		{"百分号自身", "/tmp/100%25.sh", "/tmp/100%.sh"},
		{"无需解码", "/var/log/auth.log", "/var/log/auth.log"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, err := parseTrashInfo(mkTrashInfo(tc.raw, "2026-08-27T03:14:00"), "/")
			if err != nil {
				t.Fatalf("解析失败: %v", err)
			}
			if e.OrigPath != tc.want {
				t.Errorf("路径解码错误：得到 %q，应为 %q——判据全靠路径匹配，"+
					"解码不对等于这条记录在判据眼里不存在", e.OrigPath, tc.want)
			}
		})
	}
}

// TestParseTrashInfoKeepsBadEncoding 守「解码失败不丢证据」。
//
// 畸形的 percent 编码本身可能就是有人手改过这个文件留下的。丢弃整条记录等于把这个
// 信号连同被删文件的身份一起抹掉，而保留原文至少还能指认出删的是哪个文件。
func TestParseTrashInfoKeepsBadEncoding(t *testing.T) {
	e, err := parseTrashInfo(mkTrashInfo("/var/www/html/%ZZ.php", "2026-08-27T03:14:00"), "/")
	if err != nil {
		t.Fatalf("畸形编码让整条记录被丢弃了: %v", err)
	}
	if !strings.Contains(e.OrigPath, "%ZZ.php") {
		t.Errorf("解码失败后没有保留原文：%q", e.OrigPath)
	}
}

// TestParseTrashInfoResolvesRelativePath 守相对路径补全。
//
// 挂载点上的 .Trash-<uid> 几乎总是写相对路径。不补全的话判据拿到的是「evil.sh」这样
// 没有位置的名字，而位置是判据的全部依据——「/var/log 下的文件被删」和「某个目录下
// 有人删了个文件」是完全不同的两件事，丢了前缀就都退化成后者，触发层一条都不会命中。
func TestParseTrashInfoResolvesRelativePath(t *testing.T) {
	e, err := parseTrashInfo(mkTrashInfo("html/upload/shell.php", "2026-08-27T03:14:00"), "/data/www")
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if e.OrigPath != "/data/www/html/upload/shell.php" {
		t.Errorf("相对路径没按 topDir 补全：%q", e.OrigPath)
	}

	// 绝对路径不能被 topDir 二次拼接，否则会得到 /data/www/var/log/... 这种不存在的位置，
	// 而人是按这个路径去现场核对的。
	abs, err := parseTrashInfo(mkTrashInfo("/var/log/wtmp", "2026-08-27T03:14:00"), "/data/www")
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if abs.OrigPath != "/var/log/wtmp" {
		t.Errorf("绝对路径被 topDir 拼接了：%q", abs.OrigPath)
	}
}

// TestParseTrashDateIsLocalTime 守时区。
//
// 规范里 DeletionDate 不带时区，就是本机本地时间。用 time.Parse 解会当成 UTC，
// 于是「非工作时段」判定整体偏移——在东八区，下午三点删的文件会被算成早上七点，
// 而深夜三点删的会被算成前一天上午十一点，加权项彻底失效且无声无息。
func TestParseTrashDateIsLocalTime(t *testing.T) {
	got, ok := parseTrashDate("2026-08-27T03:14:00")
	if !ok {
		t.Fatal("规范格式没解析出来")
	}
	want := time.Date(2026, 8, 27, 3, 14, 0, 0, time.Local)
	if !got.Equal(want) {
		t.Errorf("时间按 UTC 解了：得到 %s，应为本地时间 %s", got, want)
	}
	if h := got.Local().Hour(); h != 3 {
		t.Errorf("本地小时数为 %d，应为 3——非工作时段判定按它取值", h)
	}

	// 自带时区的写法照收，且不能再套一层本地时区。
	if tz, ok := parseTrashDate("2026-08-27T03:14:00Z"); !ok {
		t.Error("带 Z 的时间没解析出来")
	} else if tz.UTC().Hour() != 3 {
		t.Errorf("带 Z 的时间被当成本地时间了：%s", tz)
	}
}

// TestParseTrashInfoRejectsMalformed 守「解析不了就明确失败」。
//
// 缺段头或缺 Path 的文件不能硬凑成记录：Path 是判据的唯一输入，编一个出来就是编造证据，
// 而这份报告是要拿去定案的。
func TestParseTrashInfoRejectsMalformed(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"空内容", ""},
		{"缺段头", "Path=/var/log/wtmp\nDeletionDate=2026-08-27T03:14:00\n"},
		{"缺 Path", "[Trash Info]\nDeletionDate=2026-08-27T03:14:00\n"},
		{"Path 为空", "[Trash Info]\nPath=\nDeletionDate=2026-08-27T03:14:00\n"},
		{"完全无关的文本", "hello world\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if e, err := parseTrashInfo([]byte(tc.body), "/"); err == nil {
				t.Errorf("畸形内容被解析成了记录：%+v", e)
			}
		})
	}
}

// TestParseTrashInfoToleratesRealWorldVariants 守对真实写入方的兼容。
//
// .trashinfo 的写入方不止一个（gio、trash-cli、各家文件管理器），大小写与行尾都见过差异。
// 解析不出的后果是这条记录静默消失，所以宁可宽容——这些差异不引入任何歧义。
func TestParseTrashInfoToleratesRealWorldVariants(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"CRLF 行尾", "[Trash Info]\r\nPath=/var/log/wtmp\r\nDeletionDate=2026-08-27T03:14:00\r\n"},
		{"键名小写", "[Trash Info]\npath=/var/log/wtmp\ndeletiondate=2026-08-27T03:14:00\n"},
		{"段头大小写不同", "[TRASH INFO]\nPath=/var/log/wtmp\nDeletionDate=2026-08-27T03:14:00\n"},
		{"有空行与多余空格", "[Trash Info]\n\n  Path = /var/log/wtmp  \n\nDeletionDate=2026-08-27T03:14:00\n"},
		{"无末尾换行", "[Trash Info]\nPath=/var/log/wtmp\nDeletionDate=2026-08-27T03:14:00"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, err := parseTrashInfo([]byte(tc.body), "/")
			if err != nil {
				t.Fatalf("真实写入方的变体没解析出来: %v", err)
			}
			if e.OrigPath != "/var/log/wtmp" {
				t.Errorf("路径不对：%q", e.OrigPath)
			}
			if e.Deleted.IsZero() {
				t.Error("时间没解析出来")
			}
		})
	}
}

// TestTrashInfoPathWithEqualsSign 守含 = 的路径。
//
// strings.Cut 只切第一个 =，所以 Path=/tmp/a=b 必须得到 /tmp/a=b 而不是 /tmp/a。
// 截断后的路径指向一个不存在的文件，人拿它去现场核对会得出「记录是假的」这种错误结论。
func TestTrashInfoPathWithEqualsSign(t *testing.T) {
	e, err := parseTrashInfo(mkTrashInfo("/tmp/key=value.sh", "2026-08-27T03:14:00"), "/")
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if e.OrigPath != "/tmp/key=value.sh" {
		t.Errorf("含 = 的路径被截断了：%q", e.OrigPath)
	}
}

// TestTrashVerdictNoFalsePositiveOnNormalDeletes 守误报，这是本模块的第一红线。
//
// 一台开发机的回收站里躺着几百个文件。把「删过东西」本身当成风险会产出几百条噪声，
// 而使用者对噪声源的处理方式是把整个维度关掉——那时真正的收尾痕迹也一起看不见了。
func TestTrashVerdictNoFalsePositiveOnNormalDeletes(t *testing.T) {
	workHours := time.Date(2026, 3, 14, 15, 0, 0, 0, time.Local)
	for _, p := range []string{
		"/home/dev/Downloads/report.pdf",
		"/home/dev/Pictures/IMG_0421.jpg",
		"/home/dev/projects/app/README.md",
		"/home/dev/.cache/thumbnails/old.png",
		"/tmp/build.log",
		"/home/dev/Desktop/新建文本文档.txt",
		// 家目录里的脚本与二进制：开发机上每天都在删，不能只凭后缀就报。
		"/home/dev/projects/app/build.sh",
		"/home/dev/go/bin/oldtool",
		// 家目录里的日志：不在 /var/log 下，不构成清除系统日志。
		"/home/dev/app/logs/app.log",
	} {
		e := recycleEntry{OrigPath: p, Size: 4096, HasData: true, Deleted: workHours}
		if score, reasons := trashVerdict(e); score != 0 {
			t.Errorf("正常删除 %q 被判为 %d 分：%v\n"+
				"误报会让使用者关掉整个维度，那时真正的收尾痕迹也看不见了", p, score, reasons)
		}
	}
}

// TestTrashVerdictCatchesCleanup 守漏报：几类必须报出来的收尾动作。
func TestTrashVerdictCatchesCleanup(t *testing.T) {
	workHours := time.Date(2026, 3, 14, 15, 0, 0, 0, time.Local)
	cases := []struct {
		name    string
		path    string
		wantMin int
	}{
		{"清除系统日志", "/var/log/wtmp", 70},
		{"清除审计日志", "/var/log/audit/audit.log", 70},
		{"清除 auth.log", "/var/log/auth.log", 70},
		{"删除攻击工具", "/home/dev/fscan", 65},
		{"清理 Webshell", "/var/www/html/upload/cmd.php", 60},
		{"清理 Tomcat 下的 jsp", "/opt/tomcat/webapps/ROOT/shell.jsp", 60},
		{"删除 SSH 授权公钥", "/home/dev/.ssh/authorized_keys", 60},
		{"删除 SSH 私钥", "/root/.ssh/id_rsa", 60},
		{"删除系统二进制", "/usr/bin/curl", 45},
		{"删除 etc 配置", "/etc/crontab", 45},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := recycleEntry{OrigPath: tc.path, Deleted: workHours, HasData: true}
			score, reasons := trashVerdict(e)
			if score < tc.wantMin {
				t.Errorf("判为 %d 分，至少应有 %d：%v", score, tc.wantMin, reasons)
			}
		})
	}
}

// TestTrashVerdictWeightsDoNotTrigger 守「加权层不能自己触发上报」。
//
// 与 Windows 侧 recycleVerdict 同一条红线，也是同一次实机误报换来的：非工作时段删除、
// 内容副本缺失、可执行后缀，这三件事在正常机器上太常见，任何一个单独成立都不构成证据。
func TestTrashVerdictWeightsDoNotTrigger(t *testing.T) {
	e := recycleEntry{
		OrigPath: "/home/dev/projects/tool.sh",                    // 家目录，触发层不命中
		Deleted:  time.Date(2026, 3, 15, 3, 20, 0, 0, time.Local), // 深夜
		HasData:  false,                                           // 内容副本也没了
	}
	if score, reasons := trashVerdict(e); score != 0 {
		t.Errorf("仅凭加权项就上报了（%d 分）：%v\n"+
			"非工作时段、内容副本缺失、可执行后缀都是正常删除的常见形态，不能参与触发判断",
			score, reasons)
	}
}

// TestTrashVerdictWeightsApply 守加权层确实生效，且方向正确。
func TestTrashVerdictWeightsApply(t *testing.T) {
	base := recycleEntry{OrigPath: "/var/log/wtmp", HasData: true,
		Deleted: time.Date(2026, 3, 14, 15, 0, 0, 0, time.Local)}
	plain, _ := trashVerdict(base)

	night := base
	night.Deleted = time.Date(2026, 3, 15, 3, 20, 0, 0, time.Local)
	nightScore, nightReasons := trashVerdict(night)
	if nightScore <= plain {
		t.Errorf("非工作时段未加权：%d vs %d", nightScore, plain)
	}
	if !strings.Contains(strings.Join(nightReasons, "\n"), "非工作时段") {
		t.Errorf("加了分却没说为什么：%v", nightReasons)
	}

	// 内容副本存否只影响措辞，不影响分数——这是实机数据推翻旧判定后定下的。
	gone := base
	gone.HasData = false
	goneScore, goneReasons := trashVerdict(gone)
	if goneScore != plain {
		t.Errorf("内容副本缺失改变了分数（%d vs %d）。一台正常机器上七成记录都没有内容副本，"+
			"拿它加权等于给每条记录白送一份分数", goneScore, plain)
	}
	all := strings.Join(goneReasons, "\n")
	if !strings.Contains(all, "无法还原") {
		t.Errorf("没说明取证可行性，调查员不知道下一步能做什么：%v", goneReasons)
	}
	// 措辞必须是 Linux 语境的：说 $R 在这边是错的，会让人去找一个不存在的文件。
	if strings.Contains(all, "$R") {
		t.Errorf("Linux 侧用了 Windows 的 $R 措辞：%v", goneReasons)
	}
	if !strings.Contains(all, "files/") {
		t.Errorf("没指明内容副本在 Trash/files/ 下，人工复核时不知道去哪找：%v", goneReasons)
	}
}

// TestTrashVerdictNoDoubleCount 守兜底判据的 sig == 0 守卫。
//
// 路径选的是「攻击工具落在 PATH 里」——把工具丢进 /usr/local/bin 是常态，而它同时命中
// 「删除的是攻击工具」和兜底的「删除的是系统目录下的文件」。后者表达的是「删的东西在
// 系统目录里，但说不出更具体的问题」，已经说出具体问题时再报一遍就是把一个证据数两遍。
//
// 没有守卫时两份分相加（70 + 50）直接顶满 100，后面的加权项——非工作时段、可执行
// 后缀——就再也区分不出紧迫程度了，而那几项恰恰是用来排优先级的。
//
// 这条最初写的是 /var/log/audit/audit.log，破坏点验证时发现它压根抓不住守卫失效：
// 兜底的前缀列表里没有 /var，那条路径无论有没有守卫都只命中一次。
func TestTrashVerdictNoDoubleCount(t *testing.T) {
	workHours := time.Date(2026, 3, 14, 15, 0, 0, 0, time.Local)
	e := recycleEntry{OrigPath: "/usr/local/bin/fscan", Deleted: workHours, HasData: true}
	score, reasons := trashVerdict(e)
	if score >= 100 {
		t.Errorf("单条记录吃到两份触发分、顶满 %d，加权项失去意义：%v", score, reasons)
	}
	// 同一件事不能报两遍。
	var sysDir int
	for _, r := range reasons {
		if strings.Contains(r, "系统目录") {
			sysDir++
		}
	}
	if sysDir > 0 {
		t.Errorf("已经报出「命中攻击工具」，兜底判据又报了一次系统目录：%v", reasons)
	}
}

// TestTrashVerdictEmptyEntry 守空记录：解析失败兜底成零值时不能凭空产出条目。
func TestTrashVerdictEmptyEntry(t *testing.T) {
	if score, reasons := trashVerdict(recycleEntry{}); score != 0 {
		t.Errorf("空记录被判为 %d 分：%v", score, reasons)
	}
}

// TestPasswdUIDNames 守 /etc/passwd 解析。
//
// 用于把挂载点回收站目录名 .Trash-1000 还原成账号名。取错列（比如拿了 gid 那列）会让
// 报告把删除动作安到另一个账号头上，而那正是要拿去追责的那个字段。
func TestPasswdUIDNames(t *testing.T) {
	lines := []string{
		"root:x:0:0:root:/root:/bin/bash",
		"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
		"dev:x:1000:1000:Dev User,,,:/home/dev:/bin/bash",
		"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
		"",                         // 空行
		"badline",                  // 无冒号
		"nouid:x::5::/tmp:/bin/sh", // uid 列为空
		":x:9:9::/tmp:/bin/sh",     // 名字为空
	}
	m := passwdUIDNames(lines)
	for uid, want := range map[int]string{0: "root", 1: "daemon", 1000: "dev", 33: "www-data"} {
		if got := m[uid]; got != want {
			t.Errorf("uid %d 解析成 %q，应为 %q", uid, got, want)
		}
	}
	if _, ok := m[9]; ok {
		t.Error("名字为空的行进了结果，会让报告显示一个空账号名")
	}
	if len(m) != 4 {
		t.Errorf("解析出 %d 条，应为 4 条（畸形行须跳过）：%v", len(m), m)
	}

	// 多个名字共用一个 uid 时保留第一条：那是系统自己解析到的那个。
	dup := passwdUIDNames([]string{
		"root:x:0:0:root:/root:/bin/bash",
		"toor:x:0:0:toor:/root:/bin/bash",
	})
	if dup[0] != "root" {
		t.Errorf("重复 uid 取了后来者 %q，与系统解析结果不一致", dup[0])
	}
}
