package host

import (
	"strings"
	"testing"

	"guardian/collector/shared"
	"guardian/model"
)

// 国产化安全模块判定的测试。
//
// 这个模块的测试比别处更吃重：我们手里没有麒麟、统信、欧拉的实机，浏览器那一轮
// 靠真实数据推翻了四条判据，这里没有那个机会。所以下面刻意把「格式变体」和
// 「不该报的不报」两类用例写厚——前者对冲「猜错了输出格式」，后者对冲
// 「把发行版默认配置当成入侵痕迹」，这两个是本模块最可能翻车的地方。

func TestParseOSRelease(t *testing.T) {
	// 引号有无并存是真实文件里的常态，不是构造出来的边界。
	const content = `NAME="openEuler"
VERSION="22.03 (LTS-SP3)"
ID="openEuler"
VERSION_ID="22.03"
PRETTY_NAME="openEuler 22.03 (LTS-SP3)"
ANSI_COLOR="0;31"
# 注释行
EMPTY=
`
	got := parseOSRelease(content)
	for k, want := range map[string]string{
		"NAME": "openEuler", "ID": "openEuler", "VERSION_ID": "22.03",
		"VERSION": "22.03 (LTS-SP3)", "EMPTY": "",
	} {
		if got[k] != want {
			t.Errorf("parseOSRelease()[%q] = %q, want %q", k, got[k], want)
		}
	}
	if _, ok := got["# 注释行"]; ok {
		t.Error("注释行被当成键值对了")
	}
}

// TestIdentifyDistro 发行版识别。
//
// 麒麟信安必须和银河麒麟分开：是两家公司、两套安全模块，判混了会去查错东西，
// 而且「查了但什么都没找到」和「这台机器没有该模块」在报告里长得一样。
func TestIdentifyDistro(t *testing.T) {
	cases := []struct {
		name      string
		os        map[string]string
		markers   map[string]string
		want      distroFamily
		wantLabel string
	}{
		{"银河麒麟桌面版",
			map[string]string{"ID": "kylin", "VERSION_ID": "V10", "PRETTY_NAME": "Kylin V10 SP1"},
			nil, distroKylin, "银河麒麟"},
		{"麒麟信安不能认成银河麒麟",
			map[string]string{"ID": "kylinsec", "VERSION_ID": "3.5"},
			nil, distroKylinSec, "麒麟信安"},
		{"统信UOS",
			map[string]string{"ID": "uos", "VERSION_ID": "20"},
			nil, distroUOS, "统信 UOS"},
		{"统信写作uniontech",
			map[string]string{"ID": "uniontech", "VERSION_ID": "20"},
			nil, distroUOS, "统信 UOS"},
		{"openEuler",
			map[string]string{"ID": "openEuler", "VERSION_ID": "22.03"},
			nil, distroEuler, "openEuler 系"},
		{"欧拉下游靠ID_LIKE认出",
			map[string]string{"ID": "someos", "ID_LIKE": "openEuler", "VERSION_ID": "1.0"},
			nil, distroEuler, "openEuler 系"},
		{"ID被改成上游值时靠标识文件兜底",
			map[string]string{"ID": "centos", "VERSION_ID": "8"},
			map[string]string{"/etc/kylin-release": "Kylin Linux Advanced Server V10"},
			distroKylin, "银河麒麟"},
		{"普通CentOS不是国产化",
			map[string]string{"ID": "centos", "VERSION_ID": "7", "PRETTY_NAME": "CentOS Linux 7"},
			nil, distroOther, "CentOS Linux 7"},
		{"Ubuntu不是国产化",
			map[string]string{"ID": "ubuntu", "ID_LIKE": "debian", "VERSION_ID": "22.04"},
			nil, distroOther, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := identifyDistro(c.os, c.markers)
			if d.Family != c.want {
				t.Errorf("Family = %q, want %q（依据 %q）", d.Family, c.want, d.Evidence)
			}
			if c.wantLabel != "" && d.Label() != c.wantLabel {
				t.Errorf("Label() = %q, want %q", d.Label(), c.wantLabel)
			}
			if c.want != distroOther {
				if !d.IsDomestic() {
					t.Error("IsDomestic() = false")
				}
				// 判错家族的后果是查错模块，报告里必须留下当时凭什么判的。
				if d.Evidence == "" {
					t.Error("识别成功但没有记录识别依据")
				}
			}
		})
	}
}

// TestFieldOrPrefixMatch 词首边界匹配。
//
// 和浏览器那边的 matchAttackTool / matchDomain 是同一类约束：短标识符做纯子串
// 匹配一定会被长标识符吞掉，而这类错不报错、不崩溃，只是安静判错。
func TestFieldOrPrefixMatch(t *testing.T) {
	cases := []struct {
		s, needle string
		want      bool
	}{
		{"kylin", "kylin", true},
		{"kylinv10", "kylin", true},  // ID 带版本后缀是真实存在的写法
		{"kylin_v10", "kylin", true}, //
		{"rhel fedora", "fedora", true},
		{"openeuler", "openeuler", true},
		{"openeuler22", "openeuler", true},
		{"myopeneuler", "openeuler", false}, // 前面接东西就是另一个词
		{"centos", "cent", true},            // 词首命中，靠调用方的表顺序去消歧
		{"", "kylin", false},
		{"ubuntu debian", "kylin", false},
	}
	for _, c := range cases {
		if got := fieldOrPrefixMatch(c.s, c.needle); got != c.want {
			t.Errorf("fieldOrPrefixMatch(%q, %q) = %v, want %v", c.s, c.needle, got, c.want)
		}
	}
}

// TestIdentifyDistroOrderDependency 锁住 identifyDistro 里那张表的顺序依赖。
//
// kylinsec 与 kylin 都是「kylin 加字母后缀」的形态，词首规则本身区分不了：
// 真正把麒麟信安和银河麒麟分开的，是 kylinsec 排在 kylin 之前先被试。这是个
// 隐式依赖，重排那张表就会静默失效——麒麟信安被认成银河麒麟，然后去查一套它
// 根本没有的 KYSEC 接口，最后报告里出现一行「未发现 KYSEC」，读的人无从知道
// 这是识别错了还是真没装。所以用一个专门的测试把它钉住。
func TestIdentifyDistroOrderDependency(t *testing.T) {
	for _, id := range []string{"kylinsec", "KylinSec", "kylinsec3.5"} {
		d := identifyDistro(map[string]string{"ID": id}, nil)
		if d.Family != distroKylinSec {
			t.Errorf("ID=%q 被识别成 %q，麒麟信安与银河麒麟必须分开"+
				"（检查 identifyDistro 里 kylinsec 是否仍排在 kylin 之前）", id, d.Family)
		}
	}
	// 反向确认：银河麒麟的各种写法不能漏。
	for _, id := range []string{"kylin", "Kylin", "kylinv10"} {
		if d := identifyDistro(map[string]string{"ID": id}, nil); d.Family != distroKylin {
			t.Errorf("ID=%q 被识别成 %q, want kylin", id, d.Family)
		}
	}
}

// TestParseKysecGetStatus getstatus 的输出解析。
//
// 格式变体写得厚是有意的：本模块没有实机验证的机会，而认不出字段的后果是
// 「这台机器没开 KYSEC」——一个和「真的没开」无法区分的错误结论。
func TestParseKysecGetStatus(t *testing.T) {
	cases := []struct {
		name string
		out  string
	}{
		{"冒号分隔", `kysec status: enabled
exec control: on
net control: off
file protect: on
kmod protect: on
three protect: off
process protect: on`},
		{"空格分隔无冒号", `kysec_status    enabled
exec_control    on
net_control     off
file_protect    on
kmod_protect    on
three_protect   off
process_protect on`},
		{"大小写与多余空白", `  KYSEC Status :  Enabled
  Exec  Control :   ON
  Net Control:off
  File Protect: on
  KMOD Protect: on
  Three Protect: OFF
  Process Protect: on  `},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := parseKysecGetStatus(c.out)
			if st.Status != "enable" {
				t.Errorf("Status = %q, want enable", st.Status)
			}
			for k, want := range map[string]string{
				"exectl": "on", "netctl": "off", "fpro": "on",
				"kmod": "on", "three": "off", "ppro": "on",
			} {
				if st.Modules[k] != want {
					t.Errorf("Modules[%q] = %q, want %q", k, st.Modules[k], want)
				}
			}
			if len(st.Unparsed) > 0 {
				t.Errorf("有未解析的行: %v", st.Unparsed)
			}
		})
	}
}

// TestParseKysecStatusVariants 总开关的各种叫法必须归一。
//
// 归一化不是洁癖：判定层要比对配置值和运行值，一边读到 "enabled" 一边读到
// "enable" 会被判成不一致，凭空造出一条 70 分的高危。
func TestParseKysecStatusVariants(t *testing.T) {
	cases := map[string]string{
		"enabled": "enable", "enable": "enable", "normal": "enable", "1": "enable",
		"强制模式":      "enable",
		"enforcing": "enable", "2": "enable",
		"softmode": "softmode", "warning": "softmode", "permissive": "softmode", "4": "softmode", "软模式": "softmode",
		"disabled": "disable", "disable": "disable", "0": "disable", "关闭": "disable",
		" Enabled ": "enable", "ENABLED.": "enable",
		"whatever": "", "": "",
	}
	for in, want := range cases {
		if got := normalizeKysecStatus(in); got != want {
			t.Errorf("normalizeKysecStatus(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestParseKysecGetStatusUnparsed 认不出的行必须留下来，不能咽掉。
//
// 「本工具没看懂这几行」和「这台机器没这些功能」是完全不同的结论，
// 而静默丢弃会让它们在报告里长得一模一样。
func TestParseKysecGetStatusUnparsed(t *testing.T) {
	st := parseKysecGetStatus(`kysec status: enabled
quantum shield: engaged
exec control: on`)
	if st.Status != "enable" || st.Modules["exectl"] != "on" {
		t.Fatalf("认得出的行被未知行带崩了: %+v", st)
	}
	if len(st.Unparsed) != 1 || !strings.Contains(st.Unparsed[0], "quantum") {
		t.Errorf("未识别的行没有被保留: %v", st.Unparsed)
	}
}

func TestParseKysecConf(t *testing.T) {
	cases := []struct {
		name       string
		content    string
		wantStatus string
		wantFound  bool
	}{
		{"数字0表示关闭", "kysec_status = 0\nkysec_kid = 1\n", "disable", true},
		{"数字1表示开启", "# 注释\nkysec_status=1\n", "enable", true},
		{"V10 SP3 数字2表示强制模式", "kysec_status = 2", "enable", true},
		{"V10 SP3 数字4表示软模式", "security = \"kysec\"\nkysec = {\n  kysec_status = 4\n}\n", "softmode", true},
		{"写成单词", "kysec_status = enable", "enable", true},
		{"没有这个键", "kysec_kid = 0\n", "", false},
		{"未知状态", "kysec_status = 9", "", true},
		{"空文件", "", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, found := parseKysecConf(c.content)
			if s != c.wantStatus || found != c.wantFound {
				t.Errorf("parseKysecConf() = (%q, %v), want (%q, %v)", s, found, c.wantStatus, c.wantFound)
			}
		})
	}
}

func TestGrubKysecEnabled(t *testing.T) {
	cases := []struct {
		name              string
		content           string
		wantOn, wantFound bool
	}{
		{"专用变量里挂着", `GRUB_CMDLINE_LINUX_SECURITY="security=kysec"`, true, true},
		{"混在通用变量里", `GRUB_CMDLINE_LINUX="crashkernel=auto security=kysec quiet"`, true, true},
		{"变量在但参数被摘掉", `GRUB_CMDLINE_LINUX_SECURITY=""`, false, true},
		{"换成了别的LSM", `GRUB_CMDLINE_LINUX_SECURITY="security=selinux"`, false, true},
		{"根本没有相关变量", "GRUB_TIMEOUT=5\nGRUB_DEFAULT=0", false, false},
		{"注释掉的不算", `#GRUB_CMDLINE_LINUX_SECURITY="security=kysec"`, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			on, found := grubKysecEnabled(c.content)
			if on != c.wantOn || found != c.wantFound {
				t.Errorf("grubKysecEnabled() = (%v, %v), want (%v, %v)", on, found, c.wantOn, c.wantFound)
			}
		})
	}
}

// TestKysecVerdictConfigRuntimeMismatch 配置与运行态矛盾是本模块最强的判据。
//
// 它和 SELinux 的 setenforce 0 完全同构，也是唯一敢进 high 的那类：不依赖任何
// 关于「默认应该是什么」的假设，矛盾是机器自己说出来的。
func TestKysecVerdictConfigRuntimeMismatch(t *testing.T) {
	runtime := parseKysecGetStatus("kysec status: disabled")
	f := kysecVerdict(runtime, "enable", true, true, true, nil)
	if shared.LevelFromScore(f.Score) != model.RiskHigh {
		t.Errorf("配置 enable / 运行 disable 应判 high，实际 %d 分：%v", f.Score, f.Reasons)
	}
	if !reasonContains(f.Reasons, "setstatus disable") {
		t.Errorf("理由里没有指出具体手法：%v", f.Reasons)
	}
	// 摘要在有告警时同样要给出：读的人需要知道当时各开关的完整状态。
	if !strings.Contains(f.Summary, "运行态=disable") || !strings.Contains(f.Summary, "配置=enable") {
		t.Errorf("摘要没有同时给出运行态与配置：%q", f.Summary)
	}

	soft := parseKysecGetStatus("kysec status: softmode")
	if f := kysecVerdict(soft, "enable", true, true, true, nil); shared.LevelFromScore(f.Score) != model.RiskHigh {
		t.Errorf("配置 enable / 运行 softmode 应判 high，实际 %d 分：%v", f.Score, f.Reasons)
	}
}

// TestKysecVerdictUserlandKernelMismatch getstatus 与内核导出不一致。
//
// 这是全模块唯一能验证 getstatus 有没有被替换的地方：securityfs 里的 ppro 是内核
// 直接导出的，绕不过去，而 getstatus 是用户态二进制，正是 LD_PRELOAD 型挂钩的
// 首选目标。同样的思路见 parseProcNetSock 为什么不调 netstat。
func TestKysecVerdictUserlandKernelMismatch(t *testing.T) {
	runtime := parseKysecGetStatus("kysec status: enabled\nprocess protect: on")
	f := kysecVerdict(runtime, "enable", true, true, true, map[string]string{"ppro": "0"})
	if shared.LevelFromScore(f.Score) != model.RiskHigh {
		t.Errorf("用户态与内核态矛盾应判 high，实际 %d 分：%v", f.Score, f.Reasons)
	}
	if !reasonContains(f.Reasons, "挂钩") {
		t.Errorf("理由里没有指出工具可能被挂钩：%v", f.Reasons)
	}

	// 一致时不得报警——这条比上面那条更重要：交叉验证如果在正常情况下也报，
	// 它就不是验证而是噪声源。
	ok := kysecVerdict(runtime, "enable", true, true, true, map[string]string{"ppro": "1"})
	if ok.Score != 0 {
		t.Errorf("用户态与内核态一致却报了 %d 分：%v", ok.Score, ok.Reasons)
	}
}

// TestKysecVerdictNoFalsePositives 发行版默认配置不得被当成入侵痕迹。
//
// 这是本模块最可能翻车的地方，也是浏览器那一轮的教训在这里的对应物：一台正常的
// 麒麟服务器上，KYSEC 默认就没开、三权分立默认就是关的、引导参数默认就不带
// security=kysec。把这些报成高危，等于在整个信创机房里刷屏，而刷屏的结果是
// 使用者学会跳过这个维度——包括跳过上面那两条真正有价值的判据。
func TestKysecVerdictNoFalsePositives(t *testing.T) {
	t.Run("内核未加载KYSEC的服务器", func(t *testing.T) {
		runtime := kysecState{Status: "disable", KernelInactive: true}
		f := kysecVerdict(runtime, "enable", true, false, true, map[string]string{"status": "0"})
		if shared.LevelFromScore(f.Score) == model.RiskHigh || reasonContains(f.Reasons, "setstatus disable") {
			t.Errorf("内核未加载 KYSEC 不应被判为运行期放行：%+v", f)
		}
	})

	t.Run("交付时就关着KYSEC的服务器", func(t *testing.T) {
		runtime := parseKysecGetStatus("kysec status: disabled")
		f := kysecVerdict(runtime, "disable", true, false, true, nil)
		if shared.LevelFromScore(f.Score) == model.RiskHigh {
			t.Errorf("配置与运行态一致的 disable 被判 high（%d 分）：%v", f.Score, f.Reasons)
		}
		if !reasonContains(f.Reasons, "交付时的设定") {
			t.Errorf("理由里没有提示这可能是交付现状：%v", f.Reasons)
		}
	})

	t.Run("三权分立与网络控制默认关闭不报", func(t *testing.T) {
		runtime := parseKysecGetStatus(`kysec status: enabled
exec control: on
net control: off
file protect: on
kmod protect: on
three protect: off
process protect: on`)
		f := kysecVerdict(runtime, "enable", true, true, true, map[string]string{"ppro": "1"})
		if f.Score != 0 {
			t.Errorf("一台配置正常的麒麟被判了 %d 分：%v", f.Score, f.Reasons)
		}
	})

	t.Run("引导参数缺失但KYSEC本就没配启用", func(t *testing.T) {
		runtime := parseKysecGetStatus("kysec status: disabled")
		f := kysecVerdict(runtime, "disable", true, false, true, nil)
		if reasonContains(f.Reasons, "security=kysec") {
			t.Errorf("KYSEC 未配置启用时不该拿引导参数说事：%v", f.Reasons)
		}
	})

	t.Run("什么都没读到时保持沉默", func(t *testing.T) {
		f := kysecVerdict(kysecState{Modules: map[string]string{}}, "", false, false, false, nil)
		if f.Score != 0 {
			t.Errorf("没有任何读数却报了 %d 分：%v", f.Score, f.Reasons)
		}
	})
}

// TestKysecVerdictSubModuleOff 总开关开着、核心子模块被单独摘掉。
func TestKysecVerdictSubModuleOff(t *testing.T) {
	runtime := parseKysecGetStatus(`kysec status: enabled
exec control: off
file protect: on
kmod protect: on
process protect: on`)
	f := kysecVerdict(runtime, "enable", true, true, true, map[string]string{"ppro": "1"})
	if shared.LevelFromScore(f.Score) != model.RiskMedium {
		t.Errorf("执行控制被单独关闭应判 medium，实际 %d 分（%s）：%v",
			f.Score, shared.LevelFromScore(f.Score), f.Reasons)
	}
	if !reasonContains(f.Reasons, "执行控制") {
		t.Errorf("理由里没点名是哪个子模块：%v", f.Reasons)
	}
	// 不能进 high：各版本的默认子模块组合不同，我们无法断定「本该是 on」。
	// 这个判断得由熟悉该环境的人来下，理由里必须把这一点交代清楚。
	if !reasonContains(f.Reasons, "交付基线") {
		t.Errorf("理由里没有说明需要与基线核对：%v", f.Reasons)
	}
}

// TestKysecVerdictUnparsedSurfaced 未识别的输出行必须出现在理由里。
func TestKysecVerdictUnparsedSurfaced(t *testing.T) {
	runtime := parseKysecGetStatus("kysec status: enabled\nsomething odd here")
	f := kysecVerdict(runtime, "enable", true, true, true, nil)
	if !reasonContains(f.Reasons, "未能识别") {
		t.Errorf("未识别的行没有在结论里说明：%v", f.Reasons)
	}
	if !reasonContains(f.Reasons, "人工执行 getstatus 复核") {
		t.Errorf("没有给出把这个维度补齐的具体办法：%v", f.Reasons)
	}
}

// TestKysecSummaryAlwaysPresent 摘要在没有告警时也必须给出。
//
// 在信创环境的应急/验收里，「KYSEC 开着、执行控制 on、内核模块保护 off」这行
// 本身就是要交付的内容。更重要的是它让「没有告警」变得可信——否则读的人无从
// 区分「查了没问题」和「根本没查」。
func TestKysecSummaryAlwaysPresent(t *testing.T) {
	runtime := parseKysecGetStatus(`kysec status: enabled
exec control: on
kmod protect: off`)
	f := kysecVerdict(runtime, "enable", true, true, true, nil)
	for _, want := range []string{"运行态=enable", "配置=enable", "执行控制=on", "内核模块保护=off"} {
		if !strings.Contains(f.Summary, want) {
			t.Errorf("摘要里缺少 %q：%q", want, f.Summary)
		}
	}
	// 读不到配置文件时要说「未读到」，不能显示成空或伪装成某个默认值。
	bare := kysecVerdict(runtime, "", false, false, false, nil)
	if !strings.Contains(bare.Summary, "未读到") {
		t.Errorf("没读到配置时摘要没有如实说明：%q", bare.Summary)
	}
}

// TestElfVerifyFindingStatesOnly 统信的签名校验只陈述不判定。
//
// 我们没有统信实机，也没有 mode 取值与放行级别的权威对照表。把猜出来的取值表
// 写进判定层，产出的会是一个既不报错也不崩溃、只是安静判错的结论——浏览器那一轮
// 已经证明这类错误有多难被发现。给出读到的原值加复核办法，比给出一个可能反了的
// 结论有用。
func TestElfVerifyFindingStatesOnly(t *testing.T) {
	f := elfVerifyFinding("1", "2", true)
	if f.Score != 0 {
		t.Errorf("签名校验不该下判定，却给了 %d 分：%v", f.Score, f.Reasons)
	}
	if !strings.Contains(f.Summary, "status=1") || !strings.Contains(f.Summary, "mode=2") {
		t.Errorf("摘要没有如实给出读到的原值：%q", f.Summary)
	}
	if !reasonContains(f.Reasons, "人工核对") {
		t.Errorf("没有给出复核办法：%v", f.Reasons)
	}
	// 没发现配置时不产出任何内容，不能凭空生成一条「未发现」的告警。
	if empty := elfVerifyFinding("", "", false); empty.Score != 0 || len(empty.Reasons) != 0 {
		t.Errorf("未发现配置时不该产出内容：%+v", empty)
	}
}

// TestDistroFindingAlwaysStated 发行版识别结果每台机器都要产出，包括非国产化的。
//
// 两层理由：「没查」和「查了没问题」必须能区分；更要紧的是它能暴露识别本身的
// 错误——一台真实的麒麟被判成 CentOS（定制系统改 os-release 的情况真实存在），
// 不产出这一条，这个误判就完全无声。
func TestDistroFindingAlwaysStated(t *testing.T) {
	t.Run("国产化系统", func(t *testing.T) {
		d := identifyDistro(map[string]string{
			"ID": "kylin", "VERSION_ID": "V10", "PRETTY_NAME": "Kylin Linux Advanced Server V10",
		}, nil)
		f := distroFinding(d)
		if f.Score != 0 {
			t.Errorf("陈述性条目不该带分数，实际 %d 分", f.Score)
		}
		for _, want := range []string{"Kylin Linux Advanced Server V10", "ID=kylin", "VERSION_ID=V10"} {
			if !strings.Contains(f.Summary, want) {
				t.Errorf("摘要缺少 %q：%q", want, f.Summary)
			}
		}
		if !reasonContains(f.Reasons, "银河麒麟") || !reasonContains(f.Reasons, "/etc/os-release ID=kylin") {
			t.Errorf("没有给出判成了什么、凭什么判的：%v", f.Reasons)
		}
	})

	t.Run("非国产化系统同样要说明", func(t *testing.T) {
		d := identifyDistro(map[string]string{
			"ID": "ubuntu", "VERSION_ID": "22.04", "PRETTY_NAME": "Ubuntu 22.04.3 LTS",
		}, nil)
		f := distroFinding(d)
		if f.Score != 0 {
			t.Errorf("非国产化系统不该报分，实际 %d 分：%v", f.Score, f.Reasons)
		}
		if len(f.Reasons) == 0 {
			t.Fatal("非国产化系统时这个维度悄悄空着了——读的人无法区分「没查」和「查了没问题」")
		}
		if !reasonContains(f.Reasons, "本次未检查") {
			t.Errorf("没有明说哪些模块没查：%v", f.Reasons)
		}
		// 必须给出「如果判错了怎么补」的具体办法，这是取证自证的一部分。
		if !reasonContains(f.Reasons, "getstatus") {
			t.Errorf("没有给出人工复核的办法：%v", f.Reasons)
		}
	})

	t.Run("连os-release都读不到", func(t *testing.T) {
		f := distroFinding(identifyDistro(nil, nil))
		if !strings.Contains(f.Summary, "未能读取") {
			t.Errorf("读不到系统标识时没有如实说明：%q", f.Summary)
		}
	})
}

// TestKysecNotFoundFinding 麒麟机器上一条状态都没读到时必须显式声明。
//
// 「没装 KYSEC」和「权限不够看不到 KYSEC」的处置完全相反。让这个维度悄悄空着，
// 等于把后者伪装成前者——这正是本项目「未采集与无记录必须能被区分」那条原则
// 要防的失败模式。
func TestKysecNotFoundFinding(t *testing.T) {
	f := kysecNotFoundFinding()
	if f.Score != 0 {
		t.Errorf("读不到状态不是告警，不该报分：%d", f.Score)
	}
	if len(f.Reasons) == 0 || f.Summary == "" {
		t.Fatal("没读到状态时什么都没说")
	}
	for _, want := range []string{"未安装", "权限不足", "getstatus"} {
		if !reasonContains(f.Reasons, want) {
			t.Errorf("声明里缺少 %q：%v", want, f.Reasons)
		}
	}
	if !reasonContains(f.Reasons, "不能按「没有告警」处理") {
		t.Errorf("没有点明这条不等于安全：%v", f.Reasons)
	}
}

func TestSortCnsecFindings(t *testing.T) {
	fs := []cnsecFinding{
		{Name: "b", Score: 0},
		{Name: "c", Score: 70},
		{Name: "a", Score: 0},
		{Name: "d", Score: 35},
	}
	sortCnsecFindings(fs)
	want := []string{"c", "d", "a", "b"}
	for i, w := range want {
		if fs[i].Name != w {
			t.Errorf("排序结果[%d] = %q, want %q", i, fs[i].Name, w)
		}
	}
}
