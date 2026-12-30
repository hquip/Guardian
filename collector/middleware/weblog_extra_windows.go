//go:build windows

package middleware

import (
	"path/filepath"

	"golang.org/x/sys/windows/registry"

	"guardian/collector/shared"
	"guardian/model"
)

// 本文件只负责「去哪里找日志」，判据（特征表、评分、上限）都在跨平台的 weblogx_parse.go。
//
// 这一维度原先在 Windows 上是 `return nil`，注释写的是「中间件 error 日志解析为 Linux
// 概念」——那句话不成立。Windows + Tomcat + 冰蝎/哥斯拉是国内应急里最高频的组合之一，
// IIS 的 http.sys 错误日志更是 Windows 独有的东西。真正 Linux 独有的只是路径。

// winWebDrives Web 环境可能装在哪些盘。
//
// 只枚举 C/D/E 而不是遍历 A-Z：国内服务器把 Web 环境装在 D:\ 或 E:\ 是常态，
// 但再往后就罕见了，而遍历全部盘符会撞上断开的网络驱动器和空光驱——那种情况下
// 每一次 Glob 都要等系统超时，应急工具在现场卡住几十秒比少覆盖一个盘严重。
var winWebDrives = []string{"C:", "D:", "E:"}

// winErrLogPatterns Windows 侧 Web/PHP 错误日志模式（相对盘符，逐盘展开）。
//
// 空串开头的那几条是不带盘符前缀的绝对位置，见 winAbsErrLogPatterns。
var winErrLogPatterns = []string{
	// IIS · http.sys 内核态错误日志。IIS 没有 Apache 式的 error.log，
	// 400/503/连接被重置这些「请求根本没进到站点」的痕迹全在 HTTPERR 里。
	`\Windows\System32\LogFiles\HTTPERR\httperr*.log`,
	// Nginx for Windows（含 OpenResty）
	`\nginx\logs\*error*.log*`, `\nginx*\logs\*error*.log*`,
	`\openresty\nginx\logs\*error*.log*`,
	// phpstudy（新版 phpstudy_pro / 旧版 phpStudy），Extensions 下按组件小版本各建一层目录
	`\phpstudy_pro\Extensions\*\logs\*error*.log*`,
	`\phpstudy_pro\Extensions\*\*\logs\*error*.log*`,
	`\phpstudy_pro\Extensions\php\*\logs\*.log`,
	`\phpStudy\PHPTutorial\nginx\logs\*error*.log*`,
	`\phpStudy\PHPTutorial\Apache\logs\*error*.log*`,
	`\phpStudy\Apache\logs\*error*.log*`,
	// 宝塔 Windows 面板
	`\BtSoft\wwwlogs\*error*.log*`, `\BtSoft\panel\logs\*.log`,
	`\BtSoft\nginx\*\logs\*error*.log*`, `\BtSoft\apache\*\logs\*error*.log*`,
	`\BtSoft\php\*\logs\*.log`, `\BtSoft\temp\*error*.log*`,
	// XAMPP
	`\xampp\apache\logs\*error*.log*`, `\xampp\php\logs\*.log`,
	// WampServer
	`\wamp64\logs\*.log`, `\wamp\logs\*.log`,
	`\wamp64\bin\apache\*\logs\*error*.log*`, `\wamp\bin\apache\*\logs\*error*.log*`,
	// 独立 Apache / PHP
	`\Apache24\logs\*error*.log*`, `\Apache2*\logs\*error*.log*`,
	`\Program Files\Apache*\Apache*\logs\*error*.log*`,
	`\php\logs\*.log`, `\php\php_errors.log`,
}

// winMiddlewareLogPatterns Windows 侧 Java/中间件日志模式（相对盘符，逐盘展开）。
//
// Windows 上的 Tomcat 没有 catalina.out——那个文件是 Linux 启动脚本用 shell 重定向
// 凑出来的。装成 Windows 服务后，日志是 java.util.logging 按日期切分的
// catalina.2026-08-27.log，procrun 另外把标准输出写进 stdout_<时间戳>.log。
// 照搬 Linux 那份 catalina.out 清单会一条都找不到，而报告照样正常产出。
var winMiddlewareLogPatterns = []string{
	`\Program Files\Apache Software Foundation\Tomcat*\logs\*.log`,
	`\Program Files (x86)\Apache Software Foundation\Tomcat*\logs\*.log`,
	`\tomcat\logs\*.log`, `\tomcat*\logs\*.log`,
	`\apache-tomcat*\logs\*.log`,
	`\Program Files\Apache Software Foundation\Tomcat*\logs\catalina.out`,
	`\tomcat*\logs\catalina.out`,
	// 其他常见 Java 中间件的日志落点
	`\weblogic\user_projects\domains\*\servers\*\logs\*.log`,
	`\Oracle\Middleware\user_projects\domains\*\servers\*\logs\*.log`,
	`\jboss*\standalone\log\*.log`, `\wildfly*\standalone\log\*.log`,
	`\springboot\logs\*.log`, `\logs\*.log`,
}

// winAbsErrLogPatterns 不随盘符变化的位置（%SystemRoot% 基本不会被装到别的盘）。
var winAbsErrLogPatterns = []string{
	`C:\Windows\System32\LogFiles\HTTPERR\httperr*.log`,
	`C:\inetpub\logs\FailedReqLogFiles\*\*.xml`,
}

// CollectWebServerLogs 分析 Windows 上的 Web/中间件日志攻击痕迹，并入「日志审计」维度。
// Web 访问日志（IIS W3C / nginx combined）由跨平台 weblog.go 负责，这里补的是
// 错误日志与中间件日志——Webshell 报错、反序列化异常栈、内存马注入痕迹在那里才看得到。
func CollectWebServerLogs(days int) []model.EventLogItem {
	scope := shared.SourceFor(model.DimLogAudit, PartServerLog)
	out := collectWebServerLogs(days, discoverMiddleware(defaultMiddlewareConfigs(), model.SourceScope{}),
		expandLogGlobs(shared.DedupPaths(winHTTPErrorLogPatterns(), winAbsErrLogPatterns, perDrivePatterns(winErrLogPatterns))),
		expandLogGlobs(perDrivePatterns(winMiddlewareLogPatterns)),
		scope)
	return append(out, scanJavaMiddlewareLogs(days, scope)...)
}

func winHTTPErrorLogPatterns() []string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\HTTP\Parameters`, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer key.Close()
	dir, _, err := key.GetStringValue("ErrorLoggingDir")
	if err != nil {
		return nil
	}
	return httpErrorLogPatterns(iisPath(dir))
}

func httpErrorLogPatterns(dir string) []string {
	if !filepath.IsAbs(dir) {
		return nil
	}
	return []string{filepath.Join(dir, "HTTPERR", "httperr*.log"), filepath.Join(dir, "httperr*.log")}
}

// perDrivePatterns 给每条相对模式补上盘符前缀，展开成逐盘的完整模式。
func perDrivePatterns(pats []string) []string {
	out := make([]string, 0, len(pats)*len(winWebDrives))
	for _, d := range winWebDrives {
		for _, p := range pats {
			out = append(out, d+p)
		}
	}
	return out
}
