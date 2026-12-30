//go:build linux

package middleware

import (
	"guardian/collector/shared"
	"guardian/model"
)

// 本文件只负责「去哪里找日志」，判据（特征表、评分、上限）都在跨平台的 weblogx_parse.go。

// webErrorLogPatterns 常见 Web/PHP 错误日志（error.log 常暴露 Webshell 报错、LFI/RCE 痕迹、上传失败等）。
//
// 每个目录都补一条 *error* 通配：vhost 的 error 日志由管理员命名（error_8080.log、
// site1.error.log），只认 error.log 会漏掉整台多站点机器。末尾的 .log* 顺带覆盖
// logrotate 产物（.log.1 / .log.2.gz，openWebLog 认得 gz）。
var webErrorLogPatterns = []string{
	"/var/log/nginx/error.log", "/var/log/nginx/error.log.1",
	"/var/log/apache2/error.log", "/var/log/apache2/error.log.1",
	"/var/log/httpd/error_log", "/var/log/httpd/error_log.1",
	"/var/log/php-fpm/error.log", "/var/log/php/error.log",
	"/var/log/php7.4-fpm.log", "/var/log/php8.0-fpm.log", "/var/log/php8.1-fpm.log",
	"/var/log/php8.2-fpm.log", "/var/log/php8.3-fpm.log",
	// vhost / 面板自定义命名
	"/var/log/nginx/*error*.log*", "/var/log/apache2/*error*.log*",
	"/var/log/httpd/*error*", "/www/wwwlogs/*error*.log*",
	"/usr/local/nginx/logs/*error*.log*", "/usr/local/apache2/logs/*error*.log*",
}

// middlewareLogPatterns 常见 Java/中间件日志（可暴露内存马/反序列化/命令执行栈）。
//
// catalina.out 之外必须带上 catalina.<日期>.log：catalina.out 是启动脚本用 shell
// 重定向凑出来的，而 systemd / Windows 服务方式部署的 Tomcat 压根不产生这个文件，
// 日志全在 java.util.logging 按日期切分的 catalina.2026-08-27.log 里。只认
// catalina.out 会在这些机器上一无所获，而报告照样出得来——查不出来的那种漏报。
var middlewareLogPatterns = []string{
	"/opt/tomcat/logs/catalina.out", "/usr/local/tomcat/logs/catalina.out",
	"/var/log/tomcat/catalina.out", "/var/log/tomcat8/catalina.out",
	"/var/log/tomcat9/catalina.out", "/var/log/tomcat10/catalina.out",
	"/opt/tomcat*/logs/catalina.*", "/usr/local/tomcat*/logs/catalina.*",
	"/var/log/tomcat*/catalina.*",
	"/opt/tomcat*/logs/localhost.*.log", "/var/log/tomcat*/localhost.*.log",
}

// CollectWebServerLogs 分析 Web 服务器/中间件日志（error.log + Tomcat 等），并入「日志审计」维度，
// 与已有 access.log 的来源 IP 聚合互补：error 日志更易暴露 Webshell 报错、RCE/LFI、上传与注入痕迹。
func CollectWebServerLogs(days int) []model.EventLogItem {
	scope := shared.SourceFor(model.DimLogAudit, PartServerLog)
	out := collectWebServerLogs(days, discoverMiddleware(defaultMiddlewareConfigs(), model.SourceScope{}),
		expandLogGlobs(webErrorLogPatterns), expandLogGlobs(middlewareLogPatterns), scope)
	return append(out, scanJavaMiddlewareLogs(days, scope)...)
}
