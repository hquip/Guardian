package forensics

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"guardian/collector/shared"
)

// buildRecycleIndex 按真实 $I 布局造一条记录，供解析测试使用。
//
// 自己造字节而不是塞一个二进制测试样本文件：这样每个字段的偏移量在测试里是**写出来**的，
// 读代码的人能直接对照格式文档核对。二进制样本只能证明「能解析这一个文件」，
// 说不清它为什么该这么解析，而偏移量算错正是这类代码唯一会犯的错。
func buildRecycleIndex(t *testing.T, ver uint64, size uint64, ft uint64, p string) []byte {
	t.Helper()
	b := make([]byte, recycleHdrLen)
	binary.LittleEndian.PutUint64(b[0:8], ver)
	binary.LittleEndian.PutUint64(b[8:16], size)
	binary.LittleEndian.PutUint64(b[16:24], ft)

	u := utf16.Encode([]rune(p))
	u = append(u, 0) // 路径以 NUL 结尾，两个版本都是

	switch ver {
	case 1:
		// 版本 1 是定长 520 字节，不足补 0。
		buf := make([]byte, recycleV1PathBytes)
		for i, c := range u {
			if (i+1)*2 > len(buf) {
				break
			}
			binary.LittleEndian.PutUint16(buf[i*2:], c)
		}
		b = append(b, buf...)
	default:
		n := make([]byte, 4)
		binary.LittleEndian.PutUint32(n, uint32(len(u)))
		b = append(b, n...)
		for _, c := range u {
			var w [2]byte
			binary.LittleEndian.PutUint16(w[:], c)
			b = append(b, w[:]...)
		}
	}
	return b
}

// recycleTestFiletime 把一个本地时间转成 FILETIME，用于构造样本。
func recycleTestFiletime(t *testing.T, s string) uint64 {
	t.Helper()
	tm, err := time.ParseInLocation("2006-01-02 15:04:05", s, time.Local)
	if err != nil {
		t.Fatalf("测试时间构造失败: %v", err)
	}
	// FILETIME 起点 1601-01-01 UTC，单位 100 纳秒。
	const epochDiff = 11644473600
	return uint64(tm.UTC().Unix()+epochDiff) * 10000000
}

func TestParseRecycleIndexBothVersions(t *testing.T) {
	const wantPath = `C:\Users\admin\Downloads\mimikatz.exe`
	ft := recycleTestFiletime(t, "2026-03-14 02:31:07")

	for _, ver := range []uint64{1, 2} {
		t.Run("版本"+shared.Itoa(int(ver)), func(t *testing.T) {
			e, err := parseRecycleIndex(buildRecycleIndex(t, ver, 1234567, ft, wantPath))
			if err != nil {
				t.Fatalf("解析失败: %v", err)
			}
			if e.OrigPath != wantPath {
				t.Errorf("路径 = %q，want %q", e.OrigPath, wantPath)
			}
			if e.Size != 1234567 {
				t.Errorf("大小 = %d，want 1234567", e.Size)
			}
			got := e.Deleted.Local().Format("2006-01-02 15:04:05")
			if got != "2026-03-14 02:31:07" {
				t.Errorf("删除时间 = %s，want 2026-03-14 02:31:07", got)
			}
		})
	}
}

// TestParseRecycleIndexHandlesUnicodePath 中文/空格路径必须原样还原。
// UTF-16 解码写错时最典型的症状就是中文变成乱码或被截断，而被删文件的路径里
// 有中文在国内环境是常态——解析错了，报告里那行字就成了无法核对的乱码。
func TestParseRecycleIndexHandlesUnicodePath(t *testing.T) {
	const p = `D:\业务数据\2026年 财务报表\导出 备份.xlsx`
	e, err := parseRecycleIndex(buildRecycleIndex(t, 2, 4096, recycleTestFiletime(t, "2026-01-02 10:00:00"), p))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if e.OrigPath != p {
		t.Errorf("路径 = %q，want %q", e.OrigPath, p)
	}
}

// TestParseRecycleIndexRejectsMalformed 格式不符时必须报错，不能「宽容解析」。
//
// 这些字节全都来自 $Recycle.Bin —— 一个所有用户都可写的目录。凑出一条记录意味着
// 报告里出现一个编造的路径和时间，而这份报告是要拿去定案的。
func TestParseRecycleIndexRejectsMalformed(t *testing.T) {
	good := buildRecycleIndex(t, 2, 100, recycleTestFiletime(t, "2026-01-02 10:00:00"), `C:\a\b.txt`)
	cases := []struct {
		name string
		b    []byte
	}{
		{"空内容", nil},
		{"短于头部", make([]byte, 10)},
		{"未知版本号", buildRecycleIndex(t, 7, 100, 0, `C:\a\b.txt`)},
		{"版本1路径区不完整", buildRecycleIndex(t, 1, 100, 0, `C:\a\b.txt`)[:recycleHdrLen+100]},
		{"版本2被截断", good[:len(good)-6]},
		{"版本2长度字段为0", func() []byte {
			b := append([]byte(nil), good...)
			binary.LittleEndian.PutUint32(b[recycleHdrLen:recycleHdrLen+4], 0)
			return b
		}()},
		{"版本2长度字段超大（伪造以撑爆内存）", func() []byte {
			b := append([]byte(nil), good...)
			binary.LittleEndian.PutUint32(b[recycleHdrLen:recycleHdrLen+4], 0xFFFFFFFF)
			return b
		}()},
		{"路径为空", buildRecycleIndex(t, 2, 100, 0, "")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if e, err := parseRecycleIndex(tc.b); err == nil {
				t.Errorf("畸形记录被解析成了 %+v，应当报错", e)
			}
		})
	}
}

// TestRecycleIndexToData $I 与 $R 的配对规则。配错的后果是把所有记录都判成
// 「内容文件已丢失」，凭空加 20 分——一个静默的、全局性的误报。
func TestRecycleIndexToData(t *testing.T) {
	cases := map[string]string{
		"$IA1B2C3.log": "$RA1B2C3.log",
		"$I8ZQ4TY":     "$R8ZQ4TY",
		"$I.txt":       "$R.txt",
		"$R123.txt":    "", // 传进来的不是 $I
		"desktop.ini":  "",
		"$":            "",
	}
	for in, want := range cases {
		if got := recycleIndexToData(in); got != want {
			t.Errorf("recycleIndexToData(%q) = %q，want %q", in, got, want)
		}
	}
}

// TestRecycleVerdictBenignDeletionsSilent 正常删除一条都不该上报。
//
// 这组是本模块的地基。回收站里躺着几百个文件是每台办公机的常态，把「删过东西」
// 当成风险，产出的就是几百条噪声——而使用者对噪声源的处理方式是把整个维度关掉，
// 那时真正的收尾痕迹也一起看不见了。
func TestRecycleVerdictBenignDeletionsSilent(t *testing.T) {
	benign := []string{
		`C:\Users\zhangsan\Downloads\chrome_installer.exe`, // 装完就删的安装包
		`C:\Users\zhangsan\Desktop\会议纪要.docx`,
		`C:\Users\zhangsan\Documents\报销单 副本.xlsx`,
		`D:\素材\video_final_v3.mp4`,
		`C:\Users\zhangsan\Downloads\driver_setup.msi`,
		`C:\Program Files\SomeApp\uninstall.log`, // 卸载留下的日志
		`C:\Users\zhangsan\AppData\Local\Temp\build.bat`,
		`D:\code\project\node_modules\.cache\index.js`,
	}
	for _, p := range benign {
		t.Run(p, func(t *testing.T) {
			e := RecycleEntry{OrigPath: p, Size: 4096, HasData: true,
				Deleted: time.Date(2026, 3, 14, 15, 4, 5, 0, time.Local)} // 工作时段
			if score, reasons := recycleVerdict(e); score != 0 {
				t.Errorf("正常删除被判为 %d 分：%v\n"+
					"误报会让使用者关掉整个维度，那时真正的收尾痕迹也看不见了", score, reasons)
			}
		})
	}
}

func TestRecycleVerdictFlagsSuspicious(t *testing.T) {
	workHours := time.Date(2026, 3, 14, 15, 4, 5, 0, time.Local)
	cases := []struct {
		name    string
		entry   RecycleEntry
		wantMin int
		wantHit string
	}{{
		name:    "事件日志被删",
		entry:   RecycleEntry{OrigPath: `C:\Windows\System32\winevt\Logs\Security.evtx`, Deleted: workHours, HasData: true},
		wantMin: 70,
		wantHit: "事件日志",
	}, {
		name:    "攻击工具被删",
		entry:   RecycleEntry{OrigPath: `C:\Users\admin\Downloads\mimikatz.exe`, Deleted: workHours, HasData: true},
		wantMin: 70,
		wantHit: "mimikatz",
	}, {
		name:    "Web 目录下的脚本被删",
		entry:   RecycleEntry{OrigPath: `C:\inetpub\wwwroot\upload\cmd.aspx`, Deleted: workHours, HasData: true},
		wantMin: 65,
		wantHit: "Webshell",
	}, {
		name:    "Tomcat webapps 下的 jsp 被删",
		entry:   RecycleEntry{OrigPath: `D:\tomcat\webapps\ROOT\shell.jsp`, Deleted: workHours, HasData: true},
		wantMin: 65,
		wantHit: "Web 站点目录",
	}, {
		name:    "系统目录下的文件被删",
		entry:   RecycleEntry{OrigPath: `C:\Windows\System32\drivers\evil.sys`, Deleted: workHours, HasData: true},
		wantMin: 50,
		wantHit: "系统目录",
	}, {
		name:    "Prefetch 执行痕迹被删",
		entry:   RecycleEntry{OrigPath: `C:\Windows\Prefetch\FSCAN.EXE-1A2B3C4D.pf`, Deleted: workHours, HasData: true},
		wantMin: 70,
		wantHit: "Prefetch",
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			score, reasons := recycleVerdict(tc.entry)
			if score < tc.wantMin {
				t.Errorf("判为 %d 分，至少应有 %d：%v", score, tc.wantMin, reasons)
			}
			if !strings.Contains(strings.Join(reasons, " | "), tc.wantHit) {
				t.Errorf("理由 %v 未含 %q", reasons, tc.wantHit)
			}
		})
	}
}

// TestRecycleVerdictNoDoubleCount 守兜底判据的 sig == 0 守卫。
//
// 路径选的是「攻击工具落在系统目录里」——把工具丢进 System32 是常见做法，而它同时命中
// 「删除的是攻击工具」和兜底的「删除的是系统目录下的文件」。后者表达的是「删的东西在
// 系统目录里，但说不出更具体的问题」，已经说出具体问题时再报一遍就是把一个证据数两遍。
//
// 补这条测试是因为守卫此前没有任何断言钉住：TestRecycleVerdictFlagsSuspicious 里的
// winevt\Logs\Security.evtx 用的是 wantMin 70，守卫失效后它变成 100 分，那条断言照样通过。
// Linux 侧 trashVerdict 有同一个守卫、同一个理由，对称的测试在 trash_parse_test.go。
func TestRecycleVerdictNoDoubleCount(t *testing.T) {
	workHours := time.Date(2026, 3, 14, 15, 0, 0, 0, time.Local)
	e := RecycleEntry{OrigPath: `C:\Windows\System32\mimikatz.exe`, Deleted: workHours, HasData: true}
	score, reasons := recycleVerdict(e)
	if score >= 100 {
		t.Errorf("单条记录吃到两份触发分、顶满 %d，加权项失去意义：%v", score, reasons)
	}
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

// TestRecycleWeightingNeverTriggersAlone 加权项不能独立触发上报。
//
// 与 4104 脚本块判定同一条红线，也是同一次实机误报换来的：非工作时段删除、
// $R 缺失、后缀是 .exe，这三项在正常机器上都极其常见。让它们能凑出一条上报，
// 等于把「昨晚清了下载目录」报成攻击者收尾。
func TestRecycleWeightingNeverTriggersAlone(t *testing.T) {
	e := RecycleEntry{
		OrigPath: `C:\Users\zhangsan\Downloads\setup_v2.exe`, // 普通位置的普通安装包
		Size:     88 << 20,
		Deleted:  time.Date(2026, 3, 14, 3, 12, 0, 0, time.Local), // 凌晨 3 点
		HasData:  false,                                           // $R 也没了
	}
	if score, reasons := recycleVerdict(e); score != 0 {
		t.Errorf("仅凭加权项就触发了上报（%d 分）：%v\n"+
			"非工作时段、$R 缺失、可执行后缀都是正常删除的常见形态，不能参与触发判断", score, reasons)
	}
}

// TestRecycleWeightingAppliesOnceTriggered 触发之后，加权项要确实起作用。
// 光有触发层而加权层失效同样是缺陷：那样「凌晨删掉日志且内容已被抹除」
// 和「工作时间删掉日志、内容还在」会得到一样的分数，而两者的紧迫性差得远。
func TestRecycleWeightingAppliesOnceTriggered(t *testing.T) {
	base := RecycleEntry{OrigPath: `C:\Windows\System32\winevt\Logs\Security.evtx`,
		Deleted: time.Date(2026, 3, 14, 15, 0, 0, 0, time.Local), HasData: true}
	plain, _ := recycleVerdict(base)

	night := base
	night.Deleted = time.Date(2026, 3, 14, 3, 0, 0, 0, time.Local)
	nightScore, _ := recycleVerdict(night)
	if nightScore <= plain {
		t.Errorf("非工作时段未加权：%d vs %d", nightScore, plain)
	}

	// $R 缺失必须**不**影响分数，只影响说明文字。见下面那条专门的回归测试。
	gone := base
	gone.HasData = false
	goneScore, goneReasons := recycleVerdict(gone)
	if goneScore != plain {
		t.Errorf("$R 缺失改变了分数（%d vs %d），它只应影响取证可行性的说明", goneScore, plain)
	}
	if !strings.Contains(strings.Join(goneReasons, " | "), "无法还原") {
		t.Errorf("$R 缺失时应说明原文件已无法还原：%v", goneReasons)
	}

	// $R 还在时必须说出来——这是本模块最有用的一句可执行建议：证据可原样取回。
	_, okReasons := recycleVerdict(base)
	if !strings.Contains(strings.Join(okReasons, " | "), "可完整还原") {
		t.Errorf("$R 存在时应说明可还原取证：%v", okReasons)
	}
}

// TestRecycleMissingDataFileIsNotSuspicious 孤立的 $I 不是可疑信号。
//
// 这条守的是实机数据纠正过的一个错误判断。本模块最初按「$I 在而 $R 没了 =
// 内容被单独抹掉 = 有人特意处理过这个文件」加 20 分，推理听起来成立，
// 实测不成立：一台没有任何攻击的个人机上，230 条 $I 里 160 条（70%）都没有
// 配对的 $R——磁盘清理与存储感知会回收内容而留下元数据。
//
// 一个在七成正常记录上都为真的现象，不携带任何区分恶意的信息。同 4104 那次的
// ${} 判据一样，错误的根源是拿对格式的推理代替对真实分布的观察。
func TestRecycleMissingDataFileIsNotSuspicious(t *testing.T) {
	// 单靠 $R 缺失不能让一条正常删除上报。
	benign := RecycleEntry{
		OrigPath: `C:\Users\zhangsan\AppData\Local\Temp\MicrosoftEdgeDownloads\a1b2\report.xlsx`,
		Size:     43 << 10,
		Deleted:  time.Date(2025, 9, 9, 15, 9, 55, 0, time.Local),
		HasData:  false,
	}
	if score, reasons := recycleVerdict(benign); score != 0 {
		t.Errorf("孤立的 $I 让正常删除上报了（%d 分）：%v", score, reasons)
	}

	// 已经触发的记录，分数也不能因为 $R 在不在而变化。
	for _, p := range []string{
		`C:\Windows\System32\winevt\Logs\Security.evtx`,
		`C:\Users\admin\Downloads\mimikatz.exe`,
	} {
		with := RecycleEntry{OrigPath: p, HasData: true,
			Deleted: time.Date(2026, 3, 14, 15, 0, 0, 0, time.Local)}
		without := with
		without.HasData = false
		a, _ := recycleVerdict(with)
		b, _ := recycleVerdict(without)
		if a != b {
			t.Errorf("%s：$R 存在与否改变了分数（%d vs %d）", p, a, b)
		}
	}
}

// TestRecycleVerdictEmptyPathSilent 解析不出路径时不能产出条目。
func TestRecycleVerdictEmptyPathSilent(t *testing.T) {
	if score, _ := recycleVerdict(RecycleEntry{}); score != 0 {
		t.Errorf("空记录被判为 %d 分", score)
	}
}

func TestRecycleDetailShowsSIDWhenUserUnresolved(t *testing.T) {
	e := RecycleEntry{
		OrigPath: `C:\Windows\System32\winevt\Logs\Security.evtx`,
		Size:     20 << 20,
		Deleted:  time.Date(2026, 3, 14, 3, 0, 0, 0, time.Local),
		SID:      "S-1-5-21-1004336348-1177238915-682003330-1013",
		HasData:  false,
	}
	d := RecycleDetail(e)
	// 账号已被删除时 SID 查不到名字，而「删完东西再删账号」正是收尾动作的一部分。
	// 这时必须原样给出 SID，不能显示成「未知用户」把这个区别盖掉。
	if !strings.Contains(d, e.SID) {
		t.Errorf("账号名解析不出时应原样展示 SID：%s", d)
	}
	if !strings.Contains(d, "内容文件已丢失") {
		t.Errorf("$R 缺失应在摘要里标出：%s", d)
	}
	for _, want := range []string{e.OrigPath, "20.0MB", "2026-03-14 03:00:00"} {
		if !strings.Contains(d, want) {
			t.Errorf("摘要缺少 %q：%s", want, d)
		}
	}
}

func TestRecycleSize(t *testing.T) {
	cases := map[int64]string{
		0: "0 B", 512: "512 B", 1024: "1.0KB", 1536: "1.5KB",
		20 << 20: "20.0MB", 3 << 30: "3.0GB", 2 << 40: "2.0TB",
	}
	for n, want := range cases {
		if got := recycleSize(n); got != want {
			t.Errorf("recycleSize(%d) = %q，want %q", n, got, want)
		}
	}
}

// TestMatchAttackTool 工具名表的消费入口。表本身写错（比如少个逗号让两项粘连）
// 不会报编译错误，只会让匹配静默失效。
func TestMatchAttackTool(t *testing.T) {
	hits := map[string]string{
		"mimikatz.exe":       "mimikatz",
		"MIMIKATZ_X64.EXE":   "mimikatz",
		"fscan_1.8.exe":      "fscan",
		"c:/tools/frpc.ini":  "frpc",
		"SharpHound.ps1":     "sharphound",
		"notepad.exe":        "",
		"report_final.xlsx":  "",
		"processmonitor.exe": "", // 不能被 procdump/psexec 之类误撞
	}
	for in, want := range hits {
		if got := MatchAttackTool(in); got != want {
			t.Errorf("matchAttackTool(%q) = %q，want %q", in, got, want)
		}
	}
}
