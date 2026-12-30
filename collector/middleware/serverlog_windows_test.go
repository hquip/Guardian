//go:build windows

package middleware

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPerDrivePatterns(t *testing.T) {
	got := perDrivePatterns([]string{`\nginx\logs\error.log`, `\php\logs\*.log`})
	if want := 2 * len(winWebDrives); len(got) != want {
		t.Fatalf("模式数 = %d，期望 %d（2 条 × %d 个盘）", len(got), want, len(winWebDrives))
	}
	for _, p := range got {
		if len(p) < 3 || p[1] != ':' || p[2] != '\\' {
			t.Errorf("展开后的模式不是 X:\\ 形态: %q", p)
		}
	}
	if !strings.EqualFold(got[0], `C:\nginx\logs\error.log`) {
		t.Errorf("首条应是 C 盘的第一个模式，实际 %q", got[0])
	}
}

// TestCollectWebServerLogsOnRealMachine 确认 Windows 侧不再是空壳，且在没装
// 任何 Web 服务的机器上不产出噪音、不因盘符/通配把扫描卡住。
func TestCollectWebServerLogsOnRealMachine(t *testing.T) {
	got := CollectWebServerLogs(30)
	for _, it := range got {
		if it.Channel != "web-error" && it.Channel != "middleware" {
			t.Errorf("Channel 取值意外: %q", it.Channel)
		}
		if it.Detail == "" || it.RiskScore <= 0 {
			t.Errorf("条目字段不完整: %+v", it)
		}
	}
	t.Logf("本机 Web/中间件日志痕迹 %d 条（未装 Web 服务时为 0 属正常）", len(got))
}

// TestCollectWebServerLogsEndToEnd 端到端验证「路径清单 → 通配展开 → 流式扫描 → 上报」
// 整条链，不往系统目录写任何文件：把 winWebDrives 临时指向一个临时目录，
// 清单里的相对模式就落在那里。
//
// 上一个测试在本机报 0 条，那是「没装 Web 服务」的正常结果——但它和「路径清单全写错」
// 长得一模一样。这个测试补的正是那个缺口。
func TestCollectWebServerLogsEndToEnd(t *testing.T) {
	root := t.TempDir()
	mk := func(rel, content string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// 三个位置分别对应清单里三条不同形态的模式：固定目录、带版本号目录、按日期切分。
	now := time.Now().Add(-time.Hour).Format("2006-01-02 15:04:05")
	mk(`nginx\logs\error.log`,
		now+" [error] PHP Warning: eval() in /www/x.php\n")
	mk(`Program Files\Apache Software Foundation\Tomcat 9.0\logs\catalina.2026-08-27.log`,
		now+" ERROR 哥斯拉 payload decrypt failed\n")
	mk(`phpstudy_pro\Extensions\Nginx1.15.11\logs\error_8080.log`,
		now+" [error] shell_exec() has been disabled\n")

	saved := winWebDrives
	winWebDrives = []string{root}
	defer func() { winWebDrives = saved }()

	got := CollectWebServerLogs(30)
	if len(got) != 3 {
		t.Fatalf("应采到 3 条（nginx error + Tomcat 按日期日志 + phpstudy vhost），实际 %d 条: %+v",
			len(got), got)
	}

	byChannel := map[string]int{}
	joined := ""
	for _, it := range got {
		byChannel[it.Channel]++
		joined += it.Detail + "\n"
	}
	if byChannel["web-error"] != 2 || byChannel["middleware"] != 1 {
		t.Errorf("分组错误: %v（期望 web-error=2, middleware=1）", byChannel)
	}
	for _, want := range []string{"error.log", "catalina.2026-08-27.log", "error_8080.log"} {
		if !strings.Contains(joined, "["+want+"]") {
			t.Errorf("证据里缺少 %s；实际:\n%s", want, joined)
		}
	}
	if !strings.Contains(joined, "哥斯拉") {
		t.Errorf("中文特征证据丢失:\n%s", joined)
	}
}

func TestWinLogPatternsAreRelative(t *testing.T) {
	// 这两张表要经 perDrivePatterns 补盘符，条目必须是以 \ 开头的相对形态。
	// 混进一条带盘符的会变成 "C:C:\..."，静默失效。
	for name, table := range map[string][]string{
		"winErrLogPatterns":        winErrLogPatterns,
		"winMiddlewareLogPatterns": winMiddlewareLogPatterns,
	} {
		for _, p := range table {
			if !strings.HasPrefix(p, `\`) {
				t.Errorf("%s 里 %q 不是以 \\ 开头的相对模式", name, p)
			}
			if strings.Contains(p, ":") {
				t.Errorf("%s 里 %q 含盘符，补前缀后会变成 C:C:\\...", name, p)
			}
		}
	}
	// 绝对模式表反过来：必须带盘符，否则 Glob 会按当前工作目录解析。
	for _, p := range winAbsErrLogPatterns {
		if !filepath.IsAbs(p) {
			t.Errorf("winAbsErrLogPatterns 里 %q 不是绝对路径", p)
		}
	}
}

// TestWinMiddlewarePatternsCoverDatedLogs 守的是 Windows Tomcat 的命名差异。
//
// Windows 上的 Tomcat 没有 catalina.out——那个文件是 Linux 启动脚本用 shell 重定向
// 凑出来的。照搬 Linux 那份只认 catalina.out 的清单，在 Windows 上一条都找不到，
// 而报告照样正常产出：查不出来的那种漏报。
func TestWinMiddlewarePatternsCoverDatedLogs(t *testing.T) {
	dir := t.TempDir()
	logs := filepath.Join(dir, "Tomcat 9.0", "logs")
	if err := os.MkdirAll(logs, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"catalina.2026-08-27.log", "stdout_20260827.log", "localhost.2026-08-27.log"} {
		if err := os.WriteFile(filepath.Join(logs, n), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 用清单里那条形态相同的模式（带版本号目录 + 任意 .log）对着临时目录验一遍，
	// 确认它能同时捞到按日期切分的 catalina 与 procrun 的 stdout。
	got := expandLogGlobs([]string{filepath.Join(dir, "Tomcat*", "logs", "*.log")})
	if len(got) != 3 {
		t.Fatalf("应捞到 3 个日志文件，实际 %d: %v", len(got), got)
	}

	// 真实清单里必须有一条能覆盖「带版本号目录 + 任意 .log」的模式。
	var hasVersionedAnyLog bool
	for _, p := range winMiddlewareLogPatterns {
		low := strings.ToLower(p)
		if strings.Contains(low, "tomcat*") && strings.HasSuffix(low, `\*.log`) {
			hasVersionedAnyLog = true
			break
		}
	}
	if !hasVersionedAnyLog {
		t.Error("清单里没有 Tomcat*\\logs\\*.log 形态的模式，按日期切分的日志会被全部漏掉")
	}
}
