package collector

import (
	"encoding/json"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestMiddlewareAuditFindingsWithoutCredentials(t *testing.T) {
	dir := t.TempDir()
	nginx := middlewareFixture(t, dir, "nginx.conf", "load_module uploads/ngx_extra.so;")
	apache := middlewareFixture(t, dir, "httpd.conf", "LoadModule rogue_module uploads/mod_extra.so\n")
	tomcat := middlewareFixture(t, dir, "tomcat/conf/server.xml", `
		<Server><Service><Engine><Host><Valve className="com.example.ExtraValve"/>
		<Valve className="org.apache.catalina.valves.AccessLogValve"/></Host></Engine></Service></Server>`)
	middlewareFixture(t, dir, "tomcat/conf/tomcat-users.xml", `
		<tomcat-users>
		<user username="admin" password="123456" roles="tomcat, manager-gui"/>
		<user username="operator" password="fixtureUniqueLiteral" roles="admin-script"/>
		<user username="readonly" password="alice-password" roles="manager-status"/>
		<user username="hashed" password="0123456789abcdef0123456789abcdef" roles="manager-script"/>
		</tomcat-users>`)
	middlewareFixture(t, dir, "tomcat/conf/web.xml", `
		<web-app><filter><filter-class>com.example.Filter</filter-class></filter>
		<servlet><servlet-class>org.apache.jasper.servlet.JspServlet</servlet-class></servlet>
		<listener><listener-class>com.example.Listener</listener-class></listener></web-app>`)
	iis := middlewareFixture(t, dir, "applicationHost.config", `
		<configuration><system.webServer>
		<globalModules><add name="Extra" image="uploads/module.dll" /></globalModules>
		</system.webServer><location path="Example"><system.webServer>
		<isapiFilters><filter name="Example" path="uploads/filter.dll" /></isapiFilters>
		</system.webServer></location></configuration>`)
	php := middlewareFixture(t, dir, "php.ini", `
		auto_prepend_file = "uploads/prepend.php"
		auto_append_file = none
		extension_dir = uploads
		extension = module.so
		zend_extension = uploads/zend.so
	`)
	d := discoverMiddleware([]middlewareConfig{
		{kind: "nginx", path: nginx}, {kind: "apache", path: apache}, {kind: "tomcat", path: tomcat},
		{kind: "iis", path: iis}, {kind: "php", path: php},
	}, SourceScope{})
	got := auditMiddleware(d)
	want := map[string]string{
		"nginx load_module": "ngx_extra.so", "apache loadmodule": "mod_extra.so",
		"tomcat Valve": "com.example.ExtraValve", "tomcat 弱口令管理账号": "admin",
		"tomcat 疑似明文口令管理账号": "operator", "tomcat filter-class": "com.example.Filter", "tomcat listener-class": "com.example.Listener",
		"iis globalModules": "module.dll", "iis isapiFilters": "filter.dll",
		"php auto_prepend_file": "prepend.php", "php extension": "module.so", "php zend_extension": "zend.so",
	}
	for _, it := range got {
		v := want[it.Name]
		if v == "" || !strings.HasSuffix(it.Command+it.User, v) || it.Category != partMiddlewareAudit || it.RiskScore == 0 || it.Location == "" {
			t.Errorf("unexpected finding: %+v", it)
		}
		delete(want, it.Name)
	}
	if len(want) > 0 {
		t.Errorf("missing findings: %v", want)
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"123456", "fixtureUniqueLiteral", "alice-password", "0123456789abcdef"} {
		if strings.Contains(string(b), secret) {
			t.Error("account credential appears in output")
		}
	}
}

func TestMiddlewareAuditStandardModules(t *testing.T) {
	tests := []middlewareDirective{{kind: "php", name: "extension", value: "sodium"}}
	if runtime.GOOS == "windows" {
		t.Setenv("SystemRoot", `C:\Windows`)
		tests = append(tests, middlewareDirective{kind: "iis", name: "globalModules", value: `C:\Windows\System32\inetsrv\auth.dll`})
	} else {
		tests = append(tests,
			middlewareDirective{kind: "nginx", name: "load_module", value: "/usr/lib/nginx/modules/ngx_sample.so"},
			middlewareDirective{kind: "apache", name: "loadmodule", value: "/usr/lib/apache2/modules/mod_sample.so"},
			middlewareDirective{kind: "php", name: "zend_extension", value: "/usr/local/lib/php/extensions/20260101/opcache.so"})
	}
	if got := auditMiddleware(middlewareDiscovery{directives: tests}); len(got) != 0 {
		t.Errorf("standard modules flagged: %+v", got)
	}
	if got := auditMiddleware(middlewareDiscovery{}); len(got) != 0 {
		t.Errorf("empty configuration flagged: %+v", got)
	}
	if withinMiddlewareDirs(filepath.Join(t.TempDir(), "mods-other", "x.so"), []string{filepath.Join(t.TempDir(), "mods")}) {
		t.Error("module path outside allowed root accepted")
	}
}
