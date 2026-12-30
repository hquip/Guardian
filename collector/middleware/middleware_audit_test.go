package middleware

import (
	"archive/zip"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"guardian/collector/shared"
	"guardian/model"
)

func TestMiddlewareAuditTomcatPackedDescriptors(t *testing.T) {
	dir := t.TempDir()
	cfg := middlewareFixture(t, dir, "conf/server.xml", `<Server><Service><Engine><Host appBase="apps" unpackWARs="false">
		<Context path="/external" docBase="../external.war"/><Context path="/alias" docBase="flagged.war"/>
		</Host></Engine></Service></Server>`)
	member := "WEB-INF/web.xml"
	create := func(path, name, contents string) string {
		t.Helper()
		p := middlewareFixture(t, dir, path, "")
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		w := zip.NewWriter(f)
		entry, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(contents)); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		return p + "!/" + member
	}
	suspicious := `<web-app><filter><filter-class>example.fixture.FixtureShellFilter</filter-class></filter></web-app>`
	flagged := create("apps/flagged.war", member, suspicious)
	external := create("external.war", member, suspicious)
	control := create("apps/control.war", member, "<web-app/>")
	absent := create("apps/absent.war", "index.html", "")
	invalid := middlewareFixture(t, dir, "apps/invalid.war", "not a zip") + "!/" + member
	malformed := create("apps/malformed.war", member, "<web-app>")
	large := create("apps/large.war", member, strings.Repeat(" ", middlewareConfigSize+1))
	tracker := model.NewSourceTracker()
	d := discoverMiddleware([]middlewareConfig{{kind: "tomcat", path: cfg}}, tracker.Scope(model.DimPersistence, PartAudit))
	want := map[string]bool{flagged: true, external: true}
	for _, it := range auditMiddleware(d) {
		if !want[it.Location] || it.Name != "tomcat WEB-INF filter-class" {
			t.Errorf("unexpected packed finding: %+v", it)
		}
		delete(want, it.Location)
	}
	if len(want) != 0 {
		t.Errorf("missing packed findings: %v", want)
	}
	statuses := map[string]model.SourceState{flagged: model.SourceRead, external: model.SourceRead, control: model.SourceRead,
		absent: model.SourceNotFound, invalid: model.SourceHitLimit, malformed: model.SourceHitLimit, large: model.SourceHitLimit}
	for _, s := range tracker.List() {
		if expected, ok := statuses[s.Source]; ok {
			if expected != s.Status {
				t.Errorf("unexpected source status: %+v", s)
			}
			delete(statuses, s.Source)
		}
	}
	if len(statuses) != 0 {
		t.Errorf("missing source statuses: %v", statuses)
	}
}

func TestMiddlewareAuditIISHandlersRestrictionsAndTraceLogs(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SystemDrive", dir)
	t.Setenv("SystemRoot", dir)
	t.Setenv("windir", dir)
	config := middlewareFixture(t, dir, "applicationHost.config", `
		<configuration><system.applicationHost><sites>
		 <siteDefaults><traceFailedRequestsLogging enabled="true" directory="%systemdrive%/traces"/></siteDefaults>
		 <site id="1"/><site id="2"><traceFailedRequestsLogging directory="%SystemRoot%/custom"/></site>
		 <site id="3"><traceFailedRequestsLogging enabled="false" directory="%windir%/disabled"/></site>
		</sites></system.applicationHost><system.webServer>
		 <security><isapiCgiRestriction><add path="custom/enabled.dll" allowed="true"/><add path="custom/omitted.dll"/>
		 <add path="custom/enabled-uppercase.dll" allowed="TRUE"/><add path="custom/disabled.dll" allowed="false"/>
		 </isapiCgiRestriction></security>
		 <handlers><add scriptProcessor="%windir%/custom/php-cgi.exe|-arg"/><add modules="StaticFileModule"/></handlers>
		</system.webServer><location path="example"><system.webServer>
		 <handlers><add scriptProcessor="custom/local.dll"/></handlers>
		</system.webServer></location></configuration>
	`)
	expectedLogs := []string{
		middlewareFixture(t, dir, "traces/W3SVC1/fr0001.xml", ""),
		middlewareFixture(t, dir, "custom/W3SVC2/fr0002.log", ""),
	}
	middlewareFixture(t, dir, "disabled/W3SVC3/fr0003.xml", "")
	d := discoverMiddleware([]middlewareConfig{{kind: "iis", path: config}}, model.SourceScope{})
	if !slices.Equal(d.errorLogs, expectedLogs) {
		t.Errorf("trace logs = %q, want %q", d.errorLogs, expectedLogs)
	}
	want := map[string]bool{"enabled.dll": true, "enabled-uppercase.dll": true, "php-cgi.exe": true, "local.dll": true}
	for _, it := range auditMiddleware(d) {
		base := filepath.Base(it.Command)
		if !want[base] || it.Location != config {
			t.Errorf("unexpected IIS finding: %+v", it)
		}
		delete(want, base)
	}
	if len(want) != 0 {
		t.Errorf("missing IIS findings: %v", want)
	}
}

func TestMiddlewareAuditTomcatAppDescriptors(t *testing.T) {
	dir := t.TempDir()
	config := middlewareFixture(t, dir, "conf/server.xml", `<Server><Service><Engine><Host appBase="apps">
		<Context path="/external" docBase="../external"/><Context path="/missing" docBase="../missing"/>
		</Host></Engine></Service></Server>`)
	app := middlewareFixture(t, dir, "apps/app/WEB-INF/web.xml", `<web-app>
		<filter><filter-name>auth</filter-name><filter-class>com.example.AuthFilter</filter-class></filter>
		<filter><filter-name>unknown</filter-name><filter-class>A1</filter-class></filter>
		<filter-mapping><filter-name>auth</filter-name><url-pattern>/*</url-pattern></filter-mapping>
		<filter-mapping><filter-name>unknown</filter-name><url-pattern>/*</url-pattern></filter-mapping>
		<servlet><servlet-name>jsp</servlet-name><servlet-class>org.apache.jasper.servlet.JspServlet</servlet-class></servlet>
		<listener><listener-class>com.example.MemShellListener</listener-class></listener>
		</web-app>`)
	external := middlewareFixture(t, dir, "external/WEB-INF/web.xml", `<web-app>
		<servlet><servlet-name>jsp</servlet-name><servlet-class>com.example.CustomJsp</servlet-class></servlet>
		</web-app>`)
	invalid := middlewareFixture(t, dir, "apps/invalid/WEB-INF/web.xml", "<web-app>")
	tracker := model.NewSourceTracker()
	d := discoverMiddleware([]middlewareConfig{{kind: "tomcat", path: config}}, tracker.Scope(model.DimPersistence, PartAudit))
	for _, p := range []string{app, external, invalid} {
		if !slices.Contains(d.ConfigFiles, p) {
			t.Errorf("missing descriptor in evidence configs: %s", p)
		}
	}
	want := map[string]string{"A1": app, "com.example.MemShellListener": app, "com.example.CustomJsp": external}
	for _, it := range auditMiddleware(d) {
		if want[it.Command] != it.Location || it.Location == "" {
			t.Errorf("unexpected Tomcat finding: %+v", it)
		}
		delete(want, it.Command)
	}
	if len(want) != 0 {
		t.Errorf("missing Tomcat findings: %v", want)
	}
	for _, s := range tracker.List() {
		if s.Source == invalid && s.Status == model.SourceHitLimit {
			return
		}
	}
	t.Errorf("invalid descriptor did not report incomplete parsing: %+v", tracker.List())
}

func TestMiddlewareAuditPHPExtensionResolution(t *testing.T) {
	dir := t.TempDir()
	cfg := middlewareFixture(t, dir, "php/php.ini", "extension=custom\n")
	middlewareFixture(t, dir, "php/conf.d/20-config.ini", "extension_dir = ./ext\nzend_extension=missing.so\n")
	bare := middlewareFixture(t, dir, "other/php.ini", "extension=memshell\nextension=ordinary_unknown\n")
	module := "custom.so"
	if runtime.GOOS == "windows" {
		module = "php_custom.dll"
	}
	binary := "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
	resolved := middlewareFixture(t, dir, "php/ext/"+module, binary)
	d := discoverMiddleware([]middlewareConfig{{kind: "php", path: cfg}, {kind: "php", path: bare}}, model.SourceScope{})
	want := map[string]string{resolved: "文件近 30 天有修改", filepath.Join(dir, "php", "ext", "missing.so"): "不在标准目录", "memshell": "后门特征"}
	for _, it := range auditMiddlewareWithIntegrity(d, model.SourceScope{}, func(string, model.SourceScope) shared.PkgFileStatus { return shared.PkgUnknown }) {
		if reason := want[it.Command]; reason == "" || !strings.Contains(strings.Join(it.RiskReasons, " "), reason) {
			t.Errorf("unexpected PHP finding: %+v", it)
		}
		delete(want, it.Command)
	}
	if len(want) != 0 {
		t.Errorf("missing PHP findings: %v", want)
	}
}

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
	}, model.SourceScope{})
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
		if v == "" || !strings.HasSuffix(it.Command+it.User, v) || it.Category != PartAudit || it.RiskScore == 0 || it.Location == "" {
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

func TestPHPExtensionVersionResolution(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux PHP ABI layout")
	}
	root := t.TempDir()
	const elf = "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
	stock := middlewareFixture(t, root, "lib/20200930/example.so", elf)
	modified := middlewareFixture(t, root, "lib/20210902/example.so", elf)
	for _, tc := range []struct {
		config string
		want   []string
	}{
		{"etc/php/8.1/fpm/conf.d/extension.ini", []string{modified}},
		{"etc/php/8.0/cli/conf.d/extension.ini", []string{stock}},
		{"etc/php.ini", []string{stock, modified}},
		{"etc/php/9.9/conf.d/extension.ini", []string{stock, modified}},
	} {
		t.Run(tc.config, func(t *testing.T) {
			path := filepath.Join(root, tc.config)
			d := middlewareDiscovery{directives: []middlewareDirective{{kind: "php", name: "extension", value: "example", path: path, base: filepath.Dir(path)}}}
			var verified []string
			items := auditMiddlewareWithPHPPaths(d, model.SourceScope{}, func(path string, _ model.SourceScope) shared.PkgFileStatus {
				verified = append(verified, path)
				if path == modified {
					return shared.PkgModified
				}
				return shared.PkgVerified
			}, []string{filepath.Join(root, "lib", "*")})
			if strings.Join(verified, "\n") != strings.Join(tc.want, "\n") {
				t.Fatalf("verified %q, want %q", verified, tc.want)
			}
			if tc.config == "etc/php/8.0/cli/conf.d/extension.ini" {
				if len(items) != 0 {
					t.Fatalf("clean PHP version produced findings: %+v", items)
				}
				return
			}
			if len(items) != 1 || items[0].Command != modified || items[0].RiskScore != 75 {
				t.Fatalf("expected the modified PHP extension, got %+v", items)
			}
		})
	}
}

func TestPHPExtensionPackageIntegrity(t *testing.T) {
	root := t.TempDir()
	file := middlewareFixture(t, root, "extension.so", "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00")
	d := middlewareDiscovery{directives: []middlewareDirective{{kind: "php", name: "zend_extension", value: file, path: "php.ini", base: root}}}
	for _, tc := range []struct {
		status shared.PkgFileStatus
		score  int
	}{
		{shared.PkgVerified, 0}, {shared.PkgUnowned, 65}, {shared.PkgModified, 75}, {shared.PkgUnknown, 65},
	} {
		got := auditMiddlewareWithIntegrity(d, model.SourceScope{}, func(path string, _ model.SourceScope) shared.PkgFileStatus {
			if path != file {
				t.Fatalf("incorrect resolved path %s", path)
			}
			return tc.status
		})
		if tc.score == 0 {
			if len(got) != 0 {
				t.Errorf("stock package extension: %+v", got)
			}
		} else if len(got) != 1 || got[0].RiskScore != tc.score || !strings.Contains(strings.Join(got[0].RiskReasons, " "), "SHA256=") {
			t.Errorf("package status %v: %+v", tc.status, got)
		}
	}
	tracker := model.NewSourceTracker()
	src := tracker.Scope(model.DimPersistence, PartAudit)
	d.directives[0].value = filepath.Join(root, "missing.so")
	auditMiddlewareWithIntegrity(d, src, func(string, model.SourceScope) shared.PkgFileStatus { return shared.PkgUnknown })
	assertSourceState(t, tracker.List(), d.directives[0].value, model.SourceNotFound)
}

func assertSourceState(t *testing.T, statuses []model.SourceStatus, name string, state model.SourceState) {
	t.Helper()
	n := 0
	for _, s := range statuses {
		if s.Source == name {
			if s.Status != state {
				t.Errorf("source %q: got %q, want %q", name, s.Status, state)
			}
			n++
		}
	}
	if n != 1 {
		t.Errorf("source %q: got %d status records, want 1", name, n)
	}
}
