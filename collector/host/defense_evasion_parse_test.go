package host

import (
	"strings"
	"testing"

	"guardian/model"
)

func TestSELinuxMode(t *testing.T) {
	const sample = `# This file controls the state of SELinux on the system.
# SELINUX= can take one of these three values:
#     enforcing - SELinux security policy is enforced.
#     permissive - SELinux prints warnings instead of enforcing.
#     disabled - No SELinux policy is loaded.
SELINUX=enforcing
# SELINUXTYPE= can take one of these values:
SELINUXTYPE=targeted
`
	if got := selinuxMode(sample); got != "enforcing" {
		t.Errorf("= %q, want enforcing", got)
	}
	// 注释里出现的 "SELINUX=permissive" 字样不能被当成生效配置——
	// 这份文件的注释里就写着全部三个取值，按子串匹配会读出错误的模式。
	if got := selinuxMode("#SELINUX=permissive\nSELINUX=disabled\n"); got != "disabled" {
		t.Errorf("= %q, want disabled", got)
	}
	if got := selinuxMode("SELINUXTYPE=targeted\n"); got != "" {
		t.Errorf("无 SELINUX 键时应返回空，得到 %q", got)
	}
	if got := selinuxMode("SELINUX = permissive\n"); got != "permissive" {
		t.Errorf("等号两侧有空格时应能解析，得到 %q", got)
	}
}

// TestSELinuxVerdict 守住本模块最有价值的那条判据：配置与运行态不一致。
func TestSELinuxVerdict(t *testing.T) {
	cases := []struct {
		name      string
		cfg       string
		enforce   string
		wantScore int
		wantIn    string
	}{{
		// 这是攻击者临时放行的指纹：改运行态不改配置，重启就恢复，不留配置文件痕迹。
		name: "配置 enforcing 运行 permissive", cfg: "enforcing", enforce: "0",
		wantScore: 70, wantIn: "setenforce 0",
	}, {
		name: "配置 enforcing 内核未启用", cfg: "enforcing", enforce: "",
		wantScore: 55, wantIn: "selinux=0",
	}, {
		name: "配置与运行态一致的 enforcing 不报", cfg: "enforcing", enforce: "1",
		wantScore: 0,
	}, {
		name: "配置 permissive", cfg: "permissive", enforce: "0",
		wantScore: 25,
	}, {
		name: "配置 disabled", cfg: "disabled", enforce: "",
		wantScore: 20,
	}, {
		name: "无配置不报", cfg: "", enforce: "",
		wantScore: 0,
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			score, reason := selinuxVerdict(tc.cfg, tc.enforce)
			if score != tc.wantScore {
				t.Errorf("score = %d, want %d (reason=%q)", score, tc.wantScore, reason)
			}
			if tc.wantIn != "" && !strings.Contains(reason, tc.wantIn) {
				t.Errorf("reason = %q，应含 %q 以说明判据", reason, tc.wantIn)
			}
			if tc.wantScore == 0 && reason != "" {
				t.Errorf("不报时 reason 应为空，得到 %q", reason)
			}
		})
	}
}

func TestApparmorVerdict(t *testing.T) {
	if score, _ := apparmorVerdict("Y", 0); score != 60 {
		t.Errorf("启用但无 profile 应报 60，得到 %d", score)
	}
	if score, _ := apparmorVerdict("Y", 12); score != 0 {
		t.Errorf("有 profile 不应报，得到 %d", score)
	}
	// 模块本身没启用时不报：那是发行版选择，不是有人卸了 profile。
	if score, _ := apparmorVerdict("N", 0); score != 0 {
		t.Errorf("未启用 AppArmor 不应报，得到 %d", score)
	}
	if score, _ := apparmorVerdict("", 0); score != 0 {
		t.Errorf("读不到启用状态时不应报，得到 %d", score)
	}
}

func TestApparmorReadVerdict(t *testing.T) {
	if score, _ := apparmorReadVerdict("Y", "", model.SourceRead); score != 60 {
		t.Errorf("可读但 0 个 profile 应报 60，得到 %d", score)
	}
	if score, _ := apparmorReadVerdict("Y", "/usr/sbin/sshd (enforce)\n", model.SourceRead); score != 0 {
		t.Errorf("存在已加载 profile 不应报，得到 %d", score)
	}
	for _, st := range []model.SourceState{model.SourceNotFound, model.SourceNoPermission, model.SourceUnavailable} {
		if score, _ := apparmorReadVerdict("Y", "", st); score != 0 {
			t.Errorf("profiles 不可读(state=%s) 不应误判为已卸载，得到 %d", st, score)
		}
	}
}

// TestHistDisableHits 重点守精确匹配。按子串包含实现的话，HISTSIZE=10000
// 会因为含 "0" 而命中，于是每台正常机器都被报成「痕迹清除」。
func TestHistDisableHits(t *testing.T) {
	cases := []struct {
		name    string
		content string
		wantN   int
		wantIn  string
	}{{
		name:    "HISTFILE 指向 /dev/null",
		content: "export HISTFILE=/dev/null\n",
		wantN:   1, wantIn: "HISTFILE=/dev/null",
	}, {
		name:    "unset HISTFILE",
		content: "unset HISTFILE HISTSIZE\n",
		wantN:   2,
	}, {
		name:    "HISTSIZE=0",
		content: "HISTSIZE=0\nHISTFILESIZE=0\n",
		wantN:   2,
	}, {
		name:    "set +o history",
		content: "set +o history\n",
		wantN:   1, wantIn: "history",
	}, {
		name:    "set +H",
		content: "set +H\n",
		wantN:   1,
	}, {
		// 正常配置一条都不该命中，否则这个检测项没法用。
		name:    "正常的大历史配置不报",
		content: "HISTSIZE=10000\nHISTFILESIZE=20000\nHISTCONTROL=ignoreboth\nHISTTIMEFORMAT='%F %T '\nshopt -s histappend\n",
		wantN:   0,
	}, {
		name:    "注释掉的不报",
		content: "# HISTFILE=/dev/null\n#unset HISTFILE\n",
		wantN:   0,
	}, {
		name:    "带引号的值",
		content: "HISTFILE=\"/dev/null\"\n",
		wantN:   1,
	}, {
		name:    "HISTFILE 置空也是禁用",
		content: "HISTFILE=\n",
		wantN:   1,
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := histDisableHits(tc.content)
			if len(got) != tc.wantN {
				t.Errorf("命中 %d 条，want %d: %v", len(got), tc.wantN, got)
			}
			if tc.wantIn != "" && !strings.Contains(strings.Join(got, ";"), tc.wantIn) {
				t.Errorf("命中内容 %v 应含 %q", got, tc.wantIn)
			}
		})
	}
}

func TestJournaldStorage(t *testing.T) {
	const sample = `[Journal]
#Storage=auto
#Compress=yes
Storage=none
RateLimitIntervalSec=30s
`
	if got := journaldStorage(sample); got != "none" {
		t.Errorf("= %q, want none", got)
	}
	if score, _ := journaldStorageVerdict("none"); score != 65 {
		t.Errorf("Storage=none 应报 65，得到 %d", score)
	}
	if score, _ := journaldStorageVerdict("volatile"); score != 35 {
		t.Errorf("Storage=volatile 应报 35，得到 %d", score)
	}
	for _, s := range []string{"auto", "persistent", ""} {
		if score, _ := journaldStorageVerdict(s); score != 0 {
			t.Errorf("Storage=%q 不应报，得到 %d", s, score)
		}
	}
}

// TestLogTruncVerdict 守两件事：按文件重要性分级，以及轮转降噪。
func TestLogTruncVerdict(t *testing.T) {
	if score, _ := logTruncVerdict("/var/log/wtmp", false); score != 70 {
		t.Errorf("wtmp 为 0 应报 70，得到 %d", score)
	}
	// btmp 在从未被爆破过的机器上确实可能是 0，和 wtmp 同级会淹没真告警。
	sw, _ := logTruncVerdict("/var/log/wtmp", false)
	sb, _ := logTruncVerdict("/var/log/btmp", false)
	if sb >= sw {
		t.Errorf("btmp(%d) 的分数应低于 wtmp(%d)：前者天然可能为空", sb, sw)
	}
	if sb != 0 {
		t.Errorf("仅 btmp 为空不应报，得到 %d", sb)
	}
	// 刚轮转过的空日志是必然现象，报了就是每天固定误报一次。
	if score, _ := logTruncVerdict("/var/log/auth.log", true); score != 0 {
		t.Errorf("刚轮转过不应报，得到 %d", score)
	}
	if score, _ := logTruncVerdict("/var/log/nginx/access.log", false); score != 0 {
		t.Errorf("不在关键日志清单内的文件不应报，得到 %d", score)
	}
}

func TestLogTruncVerdictInContainer(t *testing.T) {
	for _, p := range []string{"/var/log/wtmp", "/var/log/lastlog"} {
		if score, _ := logTruncVerdictInEnv(p, false, true); score != 0 {
			t.Errorf("容器内 0 字节 %s 属默认状态不应报，得到 %d", p, score)
		}
	}
	if score, _ := logTruncVerdictInEnv("/var/log/auth.log", false, true); score != 60 {
		t.Errorf("容器内被清空的 auth.log 仍应报 60，得到 %d", score)
	}
	if score, _ := logTruncVerdictInEnv("/var/log/audit/audit.log", false, true); score != 70 {
		t.Errorf("容器内被清空的 audit.log 仍应报 70，得到 %d", score)
	}
	if score, _ := logTruncVerdictInEnv("/var/log/wtmp", false, false); score != 70 {
		t.Errorf("非容器宿主上被清空的 wtmp 仍应报 70，得到 %d", score)
	}
}

// TestFirewallOffVerdict 守「全关」与「关一个」的分级。
//
// 这个区分是这条判据能不能用的关键：单个 profile 被关是用户为了让某个服务连通而做的
// 常见操作，若与三个一起倒同罪，办公网里每台机器都会顶着一条高危，真正被勒索软件
// netsh allprofiles off 的那台就淹没在里面了。
func TestFirewallOffVerdict(t *testing.T) {
	all := []fwProfile{
		{Name: "域", Present: true, Enabled: false},
		{Name: "专用", Present: true, Enabled: false},
		{Name: "公用", Present: true, Enabled: false},
	}
	score, reason := firewallOffVerdict(all)
	if score != 75 {
		t.Errorf("三个 profile 全关应报 75，得到 %d", score)
	}
	if !strings.Contains(reason, "allprofiles") {
		t.Errorf("reason 应点明这与 netsh allprofiles off 等效，得到 %q", reason)
	}
	// 唯一能解释「防火墙合法关闭」的路径。不写出来，装了企业安全套件的机器会把
	// 这条高危当误报，连带否掉整个维度。
	if !strings.Contains(reason, "第三方") {
		t.Errorf("reason 应提示第三方套件接管的可能，得到 %q", reason)
	}

	partial := []fwProfile{
		{Name: "域", Present: true, Enabled: true},
		{Name: "专用", Present: true, Enabled: true},
		{Name: "公用", Present: true, Enabled: false},
	}
	ps, preason := firewallOffVerdict(partial)
	if ps != 45 {
		t.Errorf("单个 profile 被关应报 45，得到 %d", ps)
	}
	if ps >= score {
		t.Errorf("关一个(%d)的分数必须低于全关(%d)，否则日常操作会淹没真实攻击", ps, score)
	}
	if !strings.Contains(preason, "公用") || strings.Contains(preason, "域") {
		t.Errorf("reason 应只列出被关的那个 profile，得到 %q", preason)
	}

	if s, r := firewallOffVerdict([]fwProfile{
		{Name: "域", Present: true, Enabled: true},
		{Name: "公用", Present: true, Enabled: true},
	}); s != 0 || r != "" {
		t.Errorf("全部启用不应报，得到 %d / %q", s, r)
	}
	// 读不到注册表值时 Windows 按「启用」处理。把读失败算成关闭，会让每台权限
	// 受限的机器都报高危——这类必然误报比漏报更快毁掉一个检测项。
	if s, _ := firewallOffVerdict([]fwProfile{
		{Name: "域", Present: false},
		{Name: "专用", Present: false},
		{Name: "公用", Present: false},
	}); s != 0 {
		t.Errorf("三个 profile 都读不到时不应报，得到 %d", s)
	}
	// 只读到一个 profile 且它是关的：够不上「全关」那条指纹，因为另外两个状态未知。
	if s, _ := firewallOffVerdict([]fwProfile{
		{Name: "公用", Present: true, Enabled: false},
		{Name: "域", Present: false},
	}); s != 45 {
		t.Errorf("只读到一个 profile 时应按部分关闭报 45，得到 %d", s)
	}
}

// TestNormalizeImagePath 守 ImagePath 的形态归一。
//
// 解析失败的方向是「看起来不在系统目录里」，于是每个出厂服务都变成可疑项——
// 这条判据是否可用，全靠这个函数认得那几种写法。
func TestNormalizeImagePath(t *testing.T) {
	cases := []struct{ in, want string }{
		{`\SystemRoot\System32\drivers\volsnap.sys`, `\systemroot\system32\drivers\volsnap.sys`},
		{`C:\Windows\system32\svchost.exe -k netsvcs`, `\windows\system32\svchost.exe`},
		{`%SystemRoot%\system32\lsass.exe`, `\windows\system32\lsass.exe`},
		{`\??\C:\Windows\System32\drivers\x.sys`, `\windows\system32\drivers\x.sys`},
		// 路径本身带空格，所以不能按第一个空格切——按 .exe 切才对。
		{`"C:\Program Files\Some Vendor\agent.exe" --service`, `\program files\some vendor\agent.exe`},
		{`C:\Program Files\Some Vendor\agent.exe -k run`, `\program files\some vendor\agent.exe`},
		{`C:\Users\victim\AppData\Local\Temp\evil.exe`, `\users\victim\appdata\local\temp\evil.exe`},
		// 内核驱动多用相对路径，基准是 %SystemRoot%。不补前缀就全成了「不在系统目录」，
		// 实机上 SafeBoot\Network 有 16 项是这个写法。
		{`system32\DRIVERS\http.sys`, `\windows\system32\drivers\http.sys`},
		{`System32\Drivers\dfsc.sys`, `\windows\system32\drivers\dfsc.sys`},
		{"", ""},
	}
	for _, c := range cases {
		if got := normalizeImagePath(c.in); got != c.want {
			t.Errorf("normalizeImagePath(%q)\n = %q\nwant %q", c.in, got, c.want)
		}
	}
}

func TestLooksLikeDeviceClassGUID(t *testing.T) {
	// SafeBoot 白名单里出厂就带着一批这种设备安装类 GUID。
	for _, ok := range []string{
		"{4D36E965-E325-11CE-BFC1-08002BE10318}",
		"{36fc9e60-c465-11cf-8056-444553540000}",
	} {
		if !looksLikeDeviceClassGUID(ok) {
			t.Errorf("%q 应识别为设备类 GUID，否则出厂项会被报成可疑", ok)
		}
	}
	for _, bad := range []string{
		"MyEvilSvc", "", "{not-a-guid}", "{4D36E965-E325-11CE-BFC1-08002BE1031}",
		"4D36E965-E325-11CE-BFC1-08002BE10318", "{4D36E965_E325_11CE_BFC1_08002BE10318}",
	} {
		if looksLikeDeviceClassGUID(bad) {
			t.Errorf("%q 不该被当成设备类 GUID：那会让攻击者用相似名字绕过检测", bad)
		}
	}
}

// TestSafeBootEntryVerdict 守「靠 ImagePath 判定」这个方向。
//
// 先前的实现靠一份出厂名单认定可疑，实测在 Windows 11 上 91 项里误报 48 项，
// 连 camsvc（相机服务）都被判成 70 分高危——名单永远补不全，而系统更新会刷新
// 正常项的键写入时间，靠时间戳兜底同样救不回来。这些用例守的就是不许退回那条路。
func TestSafeBootEntryVerdict(t *testing.T) {
	cases := []struct {
		name      string
		entry     string
		image     string
		recent    bool
		wantScore int
		wantIn    string
	}{{
		// Snatch 勒索的做法：注册服务 → 加进白名单 → 重启进安全模式加密。
		name: "指向用户可写目录且最近被写过", entry: "MyEvilSvc",
		image: `C:\Users\victim\AppData\Local\Temp\svc.exe`, recent: true,
		wantScore: 80, wantIn: "T1562.009",
	}, {
		// 入侵可能发生在很久以前，键时间戳也可能被后续操作覆盖，所以仍要报。
		name: "指向用户可写目录但无近期写入", entry: "MyEvilSvc",
		image: `C:\ProgramData\x\svc.exe`, recent: false,
		wantScore: 65,
	}, {
		name: "指向非系统盘的第三方程序", entry: "VendorSvc",
		image: `D:\tools\agent.exe`, recent: false, wantScore: 30,
	}, {
		// 以下都是实测被旧实现误报的真实项，必须归零。
		name: "出厂 svchost 托管服务不报", entry: "camsvc",
		image: `%SystemRoot%\system32\svchost.exe -k appmodel`, recent: true, wantScore: 0,
	}, {
		name: "出厂 lsass 托管服务不报", entry: "NTDS",
		image: `C:\Windows\system32\lsass.exe`, recent: true, wantScore: 0,
	}, {
		name: "出厂驱动不报", entry: "volsnap",
		image: `\SystemRoot\System32\drivers\volsnap.sys`, recent: true, wantScore: 0,
	}, {
		// 以下两条是实机验证抓出来的：驱动 ImagePath 常写成相对路径，
		// 而 Defender 的平台更新就装在 ProgramData\Microsoft 下。
		name: "相对路径的出厂驱动不报", entry: "NDIS",
		image: `system32\drivers\ndis.sys`, recent: true, wantScore: 0,
	}, {
		name: "Defender 平台更新目录不报", entry: "WinDefend",
		image:  `"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26030.3011-0\MsMpEng.exe"`,
		recent: true, wantScore: 0,
	}, {
		// 放行范围只到 Defender 自己的目录，第三方在 ProgramData 下的照查。
		name: "第三方在 ProgramData 下仍要报", entry: "EvilSvc",
		image: `C:\ProgramData\evil\svc.exe`, recent: false, wantScore: 65,
	}, {
		// 这条守的是放行范围不许放宽到 \programdata\microsoft\：那样只要把目录
		// 取个微软味的名字就能整体绕过，是目录白名单最容易被利用的破法。
		name: "冒用 Microsoft 目录名仍要报", entry: "EvilSvc",
		image: `C:\ProgramData\Microsoft\svc.exe`, recent: false, wantScore: 65,
	}, {
		name: "冒用 Microsoft 子目录仍要报", entry: "EvilSvc",
		image: `C:\ProgramData\Microsoft\Windows\Caches\svc.exe`, recent: true, wantScore: 80,
	}, {
		name: "SysWOW64 下的组件不报", entry: "WowSvc",
		image: `C:\Windows\SysWOW64\x.exe`, recent: true, wantScore: 0,
	}, {
		// 合法的备份/加密/EDR 软件确实会把自己加进白名单，那是这个机制的正当用途。
		name: "规范安装的第三方软件不报", entry: "VeeamAgent",
		image: `"C:\Program Files\Veeam\agent.exe" -svc`, recent: true, wantScore: 0,
	}, {
		// 驱动组名（"Boot Bus Extender" 这类）与设备类 GUID 没有对应服务键。
		name: "没有对应服务的驱动组名不报", entry: "Boot Bus Extender",
		image: "", recent: true, wantScore: 0,
	}, {
		name: "设备类 GUID 不报", entry: "{4D36E965-E325-11CE-BFC1-08002BE10318}",
		image: "", recent: true, wantScore: 0,
	}, {
		name: "空名不报", entry: "", image: `C:\Users\x\a.exe`, recent: true, wantScore: 0,
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			score, reason := safeBootEntryVerdict(tc.entry, tc.image, tc.recent)
			if score != tc.wantScore {
				t.Errorf("score = %d, want %d (reason=%q)", score, tc.wantScore, reason)
			}
			if tc.wantIn != "" && !strings.Contains(reason, tc.wantIn) {
				t.Errorf("reason = %q，应含 %q", reason, tc.wantIn)
			}
			if tc.wantScore == 0 && reason != "" {
				t.Errorf("不报时 reason 应为空，得到 %q", reason)
			}
			if tc.wantScore > 0 {
				if !strings.Contains(reason, tc.entry) {
					t.Errorf("reason 里应带上项名 %q 才能定位，得到 %q", tc.entry, reason)
				}
				// 报了却不说二进制在哪，排查者还得自己回注册表翻一遍。
				if !strings.Contains(reason, tc.image) {
					t.Errorf("reason 里应带上 ImagePath %q，得到 %q", tc.image, reason)
				}
			}
		})
	}

	// 用户可写目录必须比「非系统盘」更高危：前者是载荷落地的典型位置，
	// 后者只是软件装到了非默认盘。
	sUser, _ := safeBootEntryVerdict("A", `C:\Users\v\AppData\Local\Temp\a.exe`, false)
	sOther, _ := safeBootEntryVerdict("A", `D:\tools\a.exe`, false)
	if sUser <= sOther {
		t.Errorf("用户可写目录(%d)应比非系统盘(%d)更高危", sUser, sOther)
	}
}

// TestSafeBootActiveVerdict 守住「这份报告在安全模式下不可信」这句声明。
//
// 安全模式下服务、驱动、计划任务大量不启动，进程/自启/内存马会大面积假阴性。
// 不声明的话，一份在安全模式里跑出来的干净报告会被当成机器干净——那比不扫更糟。
func TestSafeBootActiveVerdict(t *testing.T) {
	sn, rn := safeBootActiveVerdict("Network")
	if sn != 80 {
		t.Errorf("带网络的安全模式应报 80，得到 %d", sn)
	}
	sm, rm := safeBootActiveVerdict("Minimal")
	if sm != 75 {
		t.Errorf("安全模式应报 75，得到 %d", sm)
	}
	// 带网络更危险：安全软件不加载而外连可用，正是勒索加密前想要的环境。
	if sn <= sm {
		t.Errorf("带网络的安全模式(%d)应比最小安全模式(%d)更高危", sn, sm)
	}
	for _, r := range []string{rn, rm} {
		if !strings.Contains(r, "漏报") {
			t.Errorf("reason 必须声明本次扫描会漏报，否则干净结果会被误读为机器干净：%q", r)
		}
	}
	if s, r := safeBootActiveVerdict(""); s != 0 || r != "" {
		t.Errorf("不在安全模式时不应报，得到 %d / %q", s, r)
	}
}

// TestDefaultTargetVerdict systemd 默认启动目标被改成救援模式 = Linux 侧的安全模式。
func TestDefaultTargetVerdict(t *testing.T) {
	if s, r := defaultTargetVerdict("rescue.target"); s != 70 || !strings.Contains(r, "T1562.009") {
		t.Errorf("rescue.target 应报 70 且带 ATT&CK 编号，得到 %d / %q", s, r)
	}
	// emergency 连文件系统都只挂只读 root，比 rescue 更彻底。
	se, _ := defaultTargetVerdict("emergency.target")
	sr, _ := defaultTargetVerdict("rescue.target")
	if se <= sr {
		t.Errorf("emergency(%d) 应比 rescue(%d) 更高危", se, sr)
	}
	if s, _ := defaultTargetVerdict("runlevel1.target"); s != 70 {
		t.Errorf("runlevel1.target 是 rescue 的别名，应同等对待，得到 %d", s)
	}
	for _, ok := range []string{"multi-user.target", "graphical.target", ""} {
		if s, r := defaultTargetVerdict(ok); s != 0 || r != "" {
			t.Errorf("正常启动目标 %q 不应报，得到 %d / %q", ok, s, r)
		}
	}
}

// TestUfwEnabled 解析 ufw.conf 的 ENABLED。
func TestUfwEnabled(t *testing.T) {
	const sample = `# /etc/ufw/ufw.conf
#
# Set to yes to start on boot.
ENABLED=no
# Please use the 'ufw' command to set the loglevel.
LOGLEVEL=low
`
	if got := ufwEnabled(sample); got != "no" {
		t.Errorf("= %q, want no", got)
	}
	// 注释行里就写着 "Set to yes"，按子串匹配会读成 yes 而漏掉真实的 no。
	if got := ufwEnabled("#ENABLED=yes\nENABLED=no\n"); got != "no" {
		t.Errorf("注释行不该被当成生效配置，得到 %q", got)
	}
	if got := ufwEnabled(`ENABLED="yes"`); got != "yes" {
		t.Errorf("带引号的取值应能解析，得到 %q", got)
	}
	if got := ufwEnabled("LOGLEVEL=low\n"); got != "" {
		t.Errorf("无 ENABLED 键时应返回空，得到 %q", got)
	}
}

// TestFwStoppedVerdict 查的是「装了却不跑」，不是「没装」。
func TestFwStoppedVerdict(t *testing.T) {
	s, r := fwStoppedVerdict("firewalld", false)
	if s != 60 {
		t.Errorf("已安装但未运行应报 60，得到 %d", s)
	}
	if !strings.Contains(r, "firewalld") {
		t.Errorf("reason 应带上产品名，得到 %q", r)
	}
	// 在跑就没事。没装防火墙是运维债，由 CollectHardening 出建议，不在本模块。
	if s, r := fwStoppedVerdict("firewalld", true); s != 0 || r != "" {
		t.Errorf("正在运行时不应报，得到 %d / %q", s, r)
	}
}

// TestUfwHasUserRules 守住「链声明不算规则」这个区分。
//
// ufw 的 user.rules 即使一条规则都没配，也照样带着 :ufw-user-input 这样的链声明骨架。
// 把骨架当成「配过防火墙」，会让每台装了 ufw 却没配过的机器都被报成「有人关掉了
// 配好的防火墙」——而那本该是 CollectHardening 的一条建议。
func TestUfwHasUserRules(t *testing.T) {
	const configured = `*filter
:ufw-user-input - [0:0]
:ufw-user-output - [0:0]
### RULES ###

### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p tcp --dport 22 -j ACCEPT

### END RULES ###
COMMIT
`
	if !ufwHasUserRules(configured) {
		t.Error("配了 22 端口放行规则却判为没配：会漏掉「配好的防火墙被人关掉」这个场景")
	}

	// 只有骨架，没有任何 -A 规则：这是装上 ufw 从没配过的样子。
	const skeleton = `*filter
:ufw-user-input - [0:0]
:ufw-user-output - [0:0]
:ufw-user-forward - [0:0]
### RULES ###

### END RULES ###
COMMIT
`
	if ufwHasUserRules(skeleton) {
		t.Error("空骨架被判成配过规则：装了 ufw 没配过的机器会被误报成入侵痕迹")
	}
	if ufwHasUserRules("") {
		t.Error("空内容（文件不存在时的读取结果）被判成配过规则")
	}
	// IPv6 规则写在 user6.rules 里，链名前缀是 ufw6-user-，段标记一样。
	const configured6 = `*filter
:ufw6-user-input - [0:0]
### RULES ###

### tuple ### allow tcp 443 ::/0 any ::/0 in
-A ufw6-user-input -p tcp --dport 443 -j ACCEPT

### END RULES ###
COMMIT
`
	if !ufwHasUserRules(configured6) {
		t.Error("IPv6 用户规则未被识别")
	}
	// 注释掉的规则不算生效配置（ufw 自己也往段内写 ### tuple ### 注释）。
	const commented = `### RULES ###
# -A ufw-user-input -p tcp --dport 22 -j ACCEPT
### END RULES ###
`
	if ufwHasUserRules(commented) {
		t.Error("注释行里的规则被当成了生效配置")
	}

	// 这段是本判据最要紧的一条：ufw 的内建链里就有 ufw-user-limit 和
	// ufw-user-logging-input，它们的规则由模板写在 RULES 段之外。先前按
	// "-A ufw-user-" 前缀匹配全文，这些行会让每一台装了 ufw 却没启用的机器
	// 都稳定报一条 55 分——必然误报，而必然误报会让人学会跳过整个维度。
	const templateOnly = `*filter
:ufw-user-input - [0:0]
:ufw-user-limit - [0:0]
:ufw-user-logging-input - [0:0]
### RULES ###

### END RULES ###

### LOGGING ###
-A ufw-user-logging-input -j LOG --log-prefix "[UFW BLOCK] "
### END LOGGING ###

### RATE LIMITING ###
-A ufw-user-limit -m limit --limit 3/min -j LOG --log-prefix "[UFW LIMIT BLOCK] "
-A ufw-user-limit -j REJECT
-A ufw-user-limit-accept -j ACCEPT
### END RATE LIMITING ###
COMMIT
`
	if ufwHasUserRules(templateOnly) {
		t.Error("ufw 模板自带的 ufw-user-limit / ufw-user-logging 规则被当成了用户配置：" +
			"这会让每台装了 ufw 没启用的机器都误报一条入侵痕迹")
	}

	// 文件没有段标记时（被手工重写过，或版本过老）判为「无法确认配过规则」，
	// 不报。这是有意的漏报：那种机器上 ENABLED=no 更可能是运维自己的选择。
	if ufwHasUserRules("-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n") {
		t.Error("没有 ### RULES ### 段标记时不该判定配过规则")
	}
}

// TestUfwDisabledVerdict 守 ufw 这一侧「被人关了」与「装了没配」的分界。
//
// ENABLED=no 恰好就是刚装上 ufw 时的默认值，单看它分不清两者——这也是为什么
// 不能照搬 firewalld 那条「装了却不跑」：ufw 加载完规则就退出，本来就没有进程。
func TestUfwDisabledVerdict(t *testing.T) {
	s, r := ufwDisabledVerdict("no", true)
	if s != 55 {
		t.Errorf("配过规则又关掉总开关应报 55，得到 %d", s)
	}
	if !strings.Contains(r, "T1562.004") {
		t.Errorf("reason 应带 ATT&CK 编号，得到 %q", r)
	}
	// 装了没配是运维债，归 CollectHardening 出建议。在这里报等于把建议伪装成入侵痕迹。
	if s, r := ufwDisabledVerdict("no", false); s != 0 || r != "" {
		t.Errorf("装了 ufw 但从没配过规则时不应报，得到 %d / %q", s, r)
	}
	if s, _ := ufwDisabledVerdict("yes", true); s != 0 {
		t.Errorf("ufw 已启用不应报，得到 %d", s)
	}
	// 读不到 ufw.conf（文件不存在/无权限）时不能猜，否则权限受限的机器会误报。
	if s, _ := ufwDisabledVerdict("", true); s != 0 {
		t.Errorf("读不到 ENABLED 时不应报，得到 %d", s)
	}
}

// TestSecStartVerdict 守两条判据的强度差。
//
// Start=4 是写进注册表的持久化改动，重启也不恢复，只能是 sc config / 组策略做的；
// 「设为自启却没在跑」可能是崩溃或升级中的瞬时状态。混为一谈会让前者的确定性被拉低。
func TestSecStartVerdict(t *testing.T) {
	sd, rd := secStartVerdict("火绒安全", 4, false)
	if sd != 75 {
		t.Errorf("Start=4 应报 75，得到 %d", sd)
	}
	if !strings.Contains(rd, "火绒安全") {
		t.Errorf("reason 应带上产品名，否则报告里看不出是哪款杀软被停，得到 %q", rd)
	}
	sk, rk := secStartVerdict("火绒安全", 2, false)
	if sk != 55 {
		t.Errorf("自启但未运行应报 55，得到 %d", sk)
	}
	if sk >= sd {
		t.Errorf("「自启却没在跑」(%d) 的确定性低于「被设为禁用」(%d)，分数不该更高", sk, sd)
	}
	// 崩溃与升级中间态也是这个表现，措辞必须留出这个可能。
	if !strings.Contains(rk, "崩溃") {
		t.Errorf("reason 应说明也可能是崩溃/升级，得到 %q", rk)
	}
	// 自启且在跑 = 正常，这是绝大多数机器的状态，误报一次就够让人忽略整个维度。
	if s, r := secStartVerdict("火绒安全", 2, true); s != 0 || r != "" {
		t.Errorf("自启且在运行不应报，得到 %d / %q", s, r)
	}
	// 手动启动是部分产品自己的设计，不是有人关的。
	if s, _ := secStartVerdict("某杀软", 3, false); s != 0 {
		t.Errorf("Start=3（手动）不应报，得到 %d", s)
	}
}

// TestDefenderOffVerdict 守本模块在国内环境最要紧的一处降噪。
//
// 装了 360/火绒之后 Windows 会主动让 Defender 停下（双实时防护互斥），
// DisableAntiSpyware=1 就此成为装机常态。按原先的 80 分报，等于制造一条必然出现的
// 高危——而必然出现的高危会让人学会跳过整个「防御被禁用」维度，连真告警一起跳过。
func TestDefenderOffVerdict(t *testing.T) {
	const base = 80
	const reason = "Windows Defender 被组策略整体关闭"

	// 有第三方杀软在跑：Defender 让位属正常，降到背景记录级别。
	s, r := defenderOffVerdict(base, reason, []string{"火绒安全"})
	if s >= base {
		t.Errorf("已有第三方杀软在运行时分数应降低，得到 %d（base=%d）——"+
			"不降的话国内政企机器每台都顶着一条必然出现的高危", s, base)
	}
	if s != 25 {
		t.Errorf("有第三方接管时应降到 25（背景记录），得到 %d", s)
	}
	if !strings.Contains(r, "火绒安全") {
		t.Errorf("reason 应点名是哪款杀软在接管，否则读的人无法判断，得到 %q", r)
	}
	if !strings.Contains(r, reason) {
		t.Errorf("降噪后仍须保留原始判据描述，否则取证时看不出 Defender 到底是什么状态：%q", r)
	}

	// 一个杀软都没在跑 = 真的裸奔，这正是原判据要抓的东西，不能降。
	s2, r2 := defenderOffVerdict(base, reason, nil)
	if s2 != base {
		t.Errorf("无任何第三方杀软时不应降分，得到 %d, want %d", s2, base)
	}
	if !strings.Contains(r2, "无实时防护") {
		t.Errorf("reason 应明确指出当前处于无防护状态，得到 %q", r2)
	}
}
