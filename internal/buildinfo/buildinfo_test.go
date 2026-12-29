package buildinfo

import (
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
)

// 这些测试守的是「报告能自证来源」这条契约：版本串一旦为空或格式变了，
// 报告、审计日志、证据包清单三处的自证信息会同时哑掉，而那时候已经来不及补。

func TestShortWithInjectedValues(t *testing.T) {
	restore := override(t, "v1.2.0", "abc1234", "2026-08-26T10:30:00Z")
	defer restore()

	if got := Short(); got != "v1.2.0+abc1234" {
		t.Errorf("Short() = %q, want v1.2.0+abc1234", got)
	}
}

func TestShortNeverEmpty(t *testing.T) {
	// 极端情况：ldflags 注入了空串（脚本里的 $(git rev-parse) 在非仓库目录下就会这样）。
	// 审计日志的 version 字段绝不能因此变成空——那条记录会看起来像是被人抹掉过。
	restore := override(t, "", "", "")
	defer restore()

	if got := strings.TrimSpace(Short()); got == "" {
		t.Error("注入空串时 Short() 返回了空版本，审计记录会缺少来源标识")
	}
	if got := Full(); !strings.Contains(got, runtime.GOOS) {
		t.Errorf("Full() 未包含运行平台，交叉编译的二进制出问题时无从定位:\n%s", got)
	}
}

func TestFullListsAllFields(t *testing.T) {
	restore := override(t, "v9.9.9", "deadbee", "2026-01-02T03:04:05Z")
	defer restore()

	got := Full()
	for _, want := range []string{"v9.9.9", "deadbee", "2026-01-02T03:04:05Z", runtime.Version(), runtime.GOARCH} {
		if !strings.Contains(got, want) {
			t.Errorf("-version 输出缺少 %q:\n%s", want, got)
		}
	}
	if n := strings.Count(strings.TrimSpace(got), "\n"); n != 3 {
		t.Errorf("-version 应输出 4 行（版本/提交/构建时间/运行环境），got %d 行", n+1)
	}
}

func TestParseVCS(t *testing.T) {
	set := func(kv ...string) []debug.BuildSetting {
		out := make([]debug.BuildSetting, 0, len(kv)/2)
		for i := 0; i+1 < len(kv); i += 2 {
			out = append(out, debug.BuildSetting{Key: kv[i], Value: kv[i+1]})
		}
		return out
	}
	const full = "9f1c2b7e4a83d5610fe2c9ab47d13e0852716c4d"
	cases := []struct {
		name     string
		settings []debug.BuildSetting
		wantRev  string
		wantTime string
	}{{
		name:     "干净构建截断为短哈希",
		settings: set("vcs.revision", full, "vcs.time", "2026-08-20T09:15:00Z", "vcs.modified", "false"),
		wantRev:  "9f1c2b7",
		wantTime: "2026-08-20T09:15:00Z",
	}, {
		// dirty 必须标出来：这份二进制对应的代码不在任何提交里，它出的报告没法被第三方复现。
		name:     "有未提交改动时标记 dirty",
		settings: set("vcs.revision", full, "vcs.modified", "true"),
		wantRev:  "9f1c2b7-dirty",
	}, {
		name:     "无 VCS 信息返回空",
		settings: set("GOARCH", "amd64", "CGO_ENABLED", "0"),
	}, {
		// 只有 modified 没有 revision 时不能凭空拼出一个 "-dirty"。
		name:     "缺 revision 时不生成孤立后缀",
		settings: set("vcs.modified", "true"),
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rev, when := parseVCS(tc.settings)
			if rev != tc.wantRev {
				t.Errorf("rev = %q, want %q", rev, tc.wantRev)
			}
			if when != tc.wantTime {
				t.Errorf("time = %q, want %q", when, tc.wantTime)
			}
		})
	}
}

func TestFallsBackToEmbeddedVCS(t *testing.T) {
	// 未注入时走 debug.ReadBuildInfo。能否拿到 VCS 信息取决于构建环境，所以这里只断言
	// 「不崩、不返回空」，截断与 dirty 的格式由 TestParseVCS 独立守住。
	restore := override(t, "dev", unknown, unknown)
	defer restore()

	if got := Short(); strings.TrimSpace(got) == "" {
		t.Fatal("无注入且无 VCS 信息时 Short() 返回空串")
	}
	if rev, _ := readVCS(); rev != "" && !strings.Contains(Short(), rev) {
		t.Errorf("Short() = %q 未带上工具链嵌入的提交号 %q", Short(), rev)
	}
}

// override 临时替换注入变量，返回还原函数。
// 必须还原：这三个变量是包级状态，泄漏到其他测试会让断言互相干扰。
func override(t *testing.T, ver, commitVal, bt string) func() {
	t.Helper()
	ov, oc, ob := Version, Commit, BuildTime
	Version, Commit, BuildTime = ver, commitVal, bt
	return func() { Version, Commit, BuildTime = ov, oc, ob }
}
