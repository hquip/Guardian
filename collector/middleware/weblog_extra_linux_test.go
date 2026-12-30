//go:build linux

package middleware

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
)

func TestLinuxLogPatternsAreAbsolute(t *testing.T) {
	for name, table := range map[string][]string{
		"webErrorLogPatterns":   webErrorLogPatterns,
		"middlewareLogPatterns": middlewareLogPatterns,
	} {
		for _, p := range table {
			if !strings.HasPrefix(p, "/") {
				t.Errorf("%s 里 %q 不是绝对路径，Glob 会按当前工作目录解析", name, p)
			}
		}
	}
}

// TestLinuxMiddlewarePatternsCoverDatedLogs 守的是 catalina.out 之外的命名。
//
// catalina.out 是启动脚本用 shell 重定向凑出来的，systemd 方式部署的 Tomcat 压根
// 不产生这个文件——日志全在 java.util.logging 按日期切分的 catalina.<日期>.log 里。
// 只认 catalina.out 会在那些机器上一无所获，而报告照样正常产出。
func TestLinuxMiddlewarePatternsCoverDatedLogs(t *testing.T) {
	var hasDated bool
	for _, p := range middlewareLogPatterns {
		if strings.Contains(p, "catalina.*") {
			hasDated = true
			break
		}
	}
	if !hasDated {
		t.Error("清单里没有 catalina.* 形态的模式，按日期切分的 Tomcat 日志会被全部漏掉")
	}
}

// TestLinuxWebErrPatternsCoverVhosts 守的是 vhost 自定义命名。
//
// 站点的 error 日志由管理员命名（error_8080.log、site1.error.log），只认 error.log
// 会漏掉整台多站点机器。末尾的 .log* 顺带覆盖 logrotate 产物（.log.1 / .log.2.gz）。
func TestLinuxWebErrPatternsCoverVhosts(t *testing.T) {
	var hasWildcard, hasRotated bool
	for _, p := range webErrorLogPatterns {
		if strings.Contains(p, "*error*") {
			hasWildcard = true
		}
		if strings.HasSuffix(p, ".log*") {
			hasRotated = true
		}
	}
	if !hasWildcard {
		t.Error("清单里没有 *error* 通配，vhost 的 error 日志会被漏掉")
	}
	if !hasRotated {
		t.Error("清单里没有 .log* 形态，logrotate 产物（.log.1 / .log.2.gz）会被漏掉")
	}
}

// TestCollectWebServerLogsLinuxEndToEnd 端到端验证「路径清单 → 通配展开 → 流式扫描
// → 上报」整条链，不碰真实的 /var/log：把两张清单临时指向临时目录。
//
// 与 Windows 侧同一个测试对称。两边共用 weblogx_parse.go 的判据，这里验的是
// 各自的路径层接得对——那正是重构最容易改歪、而报告看不出区别的地方。
func TestCollectWebServerLogsLinuxEndToEnd(t *testing.T) {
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
	now := time.Now().Add(-time.Hour).Format("2006/01/02 15:04:05")
	mk("nginx/error.log",
		now+" [error] PHP Warning: eval() in /www/x.php\n")
	mk("nginx/error_8080.log", // vhost 自定义命名
		now+" [error] shell_exec() has been disabled\n")
	mk("tomcat9/catalina.2026-08-27.log", // 按日期切分，不是 catalina.out
		now+" ERROR 哥斯拉 payload decrypt failed\n")
	mk("nginx/access.log", // 不该被 error 类清单捞到
		"eval( 这行在 access 日志里，不属于本维度\n")

	savedErr, savedMid := webErrorLogPatterns, middlewareLogPatterns
	webErrorLogPatterns = []string{filepath.Join(root, "nginx", "*error*.log*")}
	middlewareLogPatterns = []string{filepath.Join(root, "tomcat*", "catalina.*")}
	defer func() { webErrorLogPatterns, middlewareLogPatterns = savedErr, savedMid }()

	got := CollectWebServerLogs(30)
	if len(got) != 3 {
		t.Fatalf("应采到 3 条（error.log + vhost error + 按日期的 catalina），实际 %d 条: %+v",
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
	for _, want := range []string{"error.log", "error_8080.log", "catalina.2026-08-27.log"} {
		if !strings.Contains(joined, "["+want+"]") {
			t.Errorf("证据里缺少 %s；实际:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "[access.log]") {
		t.Errorf("access.log 被 error 类清单捞进来了:\n%s", joined)
	}
	if !strings.Contains(joined, "哥斯拉") {
		t.Errorf("中文特征证据丢失:\n%s", joined)
	}
}

// TestGlobFilesStillWorksAfterMove 确认 globFiles 提到 util.go 后 Linux 侧行为不变。
// 它有 20 多个调用点全在 Linux 文件里（cron.d、profile.d、sudoers.d……）。
func TestGlobFilesStillWorksAfterMove(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.conf"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}

	got := shared.GlobFiles(dir)
	if len(got) != 1 || filepath.Base(got[0]) != "a.conf" {
		t.Errorf("应只返回文件、不返回子目录，实际 %v", got)
	}
	if got := shared.GlobFiles(filepath.Join(dir, "nope")); got != nil {
		t.Errorf("目录不存在时应返回 nil，实际 %v", got)
	}
}
