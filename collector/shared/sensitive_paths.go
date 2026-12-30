package shared

// SensitivePaths 敏感后台 / 泄露路径（被探测即可疑）。
//
// 两个消费方：Web 日志（外部 IP 探测这些路径 = 踩点）和浏览器历史（本机有人访问
// 内网主机的这些路径 = 横向踩点）。问的是同一个问题——「这个路径是不是管理后台
// 或泄露点」——所以共用一张表，不在两处各维护一份。
var SensitivePaths = []string{
	"/.env", "/.git", "/phpmyadmin", "/wp-login.php", "/wp-admin",
	"/manager/html", "/.svn", "/.aws", "/actuator", "/druid/",
	"/solr/", "/jenkins", "/.ssh", "/.docker",
	// 中间件与注册中心的管理后台，国内政企环境里最高频的几个入口。
	// 写成带下一级的形态（/console/login 而不是裸 /console）是有意的：
	// 裸 /console 会命中大量正常应用的前端路由，而这张表里的每一条都要能
	// 独立支撑「被探测即可疑」，撑不住的条目会把整张表的可信度一起拖下去。
	"/console/login", "/console.portal", "/nacos", "/eureka/apps",
	"/swagger-ui", "/v2/api-docs", "/jmx-console", "/web-console",
}
