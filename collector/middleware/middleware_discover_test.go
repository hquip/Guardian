package middleware

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"guardian/model"
)

func middlewareFixture(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDiscoverMiddlewareConfigs(t *testing.T) {
	dir := t.TempDir()
	nginx := middlewareFixture(t, dir, "nginx/nginx.conf", `
		# load_module not-loaded.so;
		include sites/*.conf;
		load_module modules/ngx_test.so;
		http { root "web root"; access_log off; error_log "logs/error site" warn; }
	`)
	nginxSite := middlewareFixture(t, dir, "nginx/sites/site.conf", `
		include nginx.conf;
		server {
			access_log "logs/access site" combined buffer=32k;
			location /assets/ { alias "assets dir"; }
		}
	`)
	apache := middlewareFixture(t, dir, "apache/httpd.conf", `
		ServerRoot install
		IncludeOptional missing.conf
		Include mods/*.conf
		DocumentRoot "http docs"
		CustomLog "|rotatelogs log" combined
		CustomLog logs/httpd.access combined
		ErrorLog logs/httpd.error
	`)
	apacheModule := middlewareFixture(t, dir, "apache/install/mods/test.conf", "LoadModule sample_module modules/mod_sample.so\n")
	tomcat := middlewareFixture(t, dir, "tomcat/conf/server.xml", `
		<Server><Service><Engine><Host appBase="apps"><Context path="/myapp" docBase="release" />
		<Valve className="org.apache.catalina.valves.AccessLogValve" directory="custom logs" prefix="hits_" suffix=".txt" />
		</Host></Engine></Service></Server>`)
	tomcatAccess := middlewareFixture(t, dir, "tomcat/custom logs/hits_2026.txt", "")
	tomcatLog := middlewareFixture(t, dir, "tomcat/logs/catalina.out", "")
	juli := middlewareFixture(t, dir, "tomcat/conf/logging.properties", `
		1catalina.org.apache.juli.AsyncFileHandler.directory = ${catalina.base}/java logs
		1catalina.org.apache.juli.AsyncFileHandler.prefix = worker-
		1catalina.org.apache.juli.AsyncFileHandler.suffix = .txt
	`)
	juliLog := middlewareFixture(t, dir, "tomcat/java logs/worker-example.txt", "")
	iisDir := filepath.Join(dir, "iis")
	t.Setenv("GUARDIAN_MW_FIXTURE", iisDir)
	iis := middlewareFixture(t, dir, "iis/applicationHost.config", `
		<configuration><system.applicationHost><sites>
		<siteDefaults><logFile directory="%GUARDIAN_MW_FIXTURE%/custom logs" /></siteDefaults>
		<site id="19"><application path="/app"><virtualDirectory path="/docs" physicalPath="%GUARDIAN_MW_FIXTURE%/www" /></application></site>
		<site id="20"><logFile enabled="false" /></site>
		</sites></system.applicationHost></configuration>`)
	iisLog := middlewareFixture(t, dir, "iis/custom logs/W3SVC19/u_ex.log", "")
	middlewareFixture(t, dir, "iis/custom logs/W3SVC20/disabled.log", "")
	php := middlewareFixture(t, dir, "php/php.ini", "error_log = \"logs/php errors\" ; comment\n")
	phpIni := middlewareFixture(t, dir, "php/conf.d/test.ini", "extension = sodium\n")
	fpm := middlewareFixture(t, dir, "php/php-fpm.conf", "include = pool.d/*.conf\n")
	pool := middlewareFixture(t, dir, "php/pool.d/site.conf", "php_admin_value[error_log] = logs/pool\n")

	d := discoverMiddleware([]middlewareConfig{
		{kind: "nginx", path: nginx}, {kind: "apache", path: apache}, {kind: "tomcat", path: tomcat},
		{kind: "iis", path: iis}, {kind: "php", path: php}, {kind: "php", path: fpm},
	}, model.SourceScope{})

	for _, want := range []middlewareRoot{
		{filepath.Join(dir, "nginx", "web root"), ""}, {filepath.Join(dir, "nginx", "assets dir"), "/assets"},
		{filepath.Join(dir, "apache", "install", "http docs"), ""},
		{filepath.Join(dir, "tomcat", "apps"), ""}, {filepath.Join(dir, "tomcat", "apps", "release"), "/myapp"},
		{filepath.Join(iisDir, "www"), "/app/docs"},
	} {
		if !slices.Contains(d.roots, want) {
			t.Errorf("missing root %+v in %+v", want, d.roots)
		}
	}
	checkPaths := func(got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("paths = %q; want %q", got, want)
		}
	}
	checkPaths(d.accessLogs, filepath.Join(dir, "nginx", "logs", "access site"), filepath.Join(dir, "apache", "install", "logs", "httpd.access"), tomcatAccess, iisLog)
	checkPaths(d.errorLogs, filepath.Join(dir, "nginx", "logs", "error site"), filepath.Join(dir, "apache", "install", "logs", "httpd.error"),
		filepath.Join(dir, "php", "logs", "php errors"), filepath.Join(dir, "php", "logs", "pool"))
	checkPaths(d.tomcatLogs, tomcatLog, juliLog)
	for _, p := range []string{nginx, nginxSite, apache, apacheModule, tomcat, juli, iis, php, phpIni, fpm, pool} {
		if !slices.Contains(d.ConfigFiles, p) {
			t.Errorf("missing config %s", p)
		}
	}
	if len(d.ConfigFiles) != 11 {
		t.Errorf("include processed more than once or unexpected config: %v", d.ConfigFiles)
	}
}

func TestDiscoverMiddlewareNginxLocationAccessLogKeepsInheritedServerLog(t *testing.T) {
	dir := t.TempDir()
	config := middlewareFixture(t, dir, "nginx.conf", `
		http {
			access_log inherited.log;
			server {
				root site;
				location /admin/ { root private; access_log admin.log; }
			}
		}
	`)
	d := discoverMiddleware([]middlewareConfig{{kind: "nginx", path: config}}, model.SourceScope{})
	serverRoot := middlewareRoot{filepath.Join(dir, "site"), ""}
	locationRoot := middlewareRoot{filepath.Join(dir, "private", "admin"), "/admin"}
	inherited := d.AccessLogRoots[webLogPathKey(filepath.Join(dir, "inherited.log"))]
	if !slices.Contains(inherited, serverRoot) || slices.Contains(inherited, locationRoot) {
		t.Errorf("inherited log should bind the server root but not the location override: %+v", inherited)
	}
	if location := d.AccessLogRoots[webLogPathKey(filepath.Join(dir, "admin.log"))]; !slices.Contains(location, locationRoot) {
		t.Errorf("location log should bind the location root: %+v", location)
	}
}

func TestDiscoverMiddlewareNginxSlashLocationRoot(t *testing.T) {
	dir := t.TempDir()
	config := middlewareFixture(t, dir, "nginx.conf", `
		http { server { access_log access.log; location / { root site; } } }
	`)
	d := discoverMiddleware([]middlewareConfig{{kind: "nginx", path: config}}, model.SourceScope{})
	root := middlewareRoot{filepath.Join(dir, "site"), ""}
	if !slices.Contains(d.roots, root) {
		t.Errorf("location / root missing from discovered webroots: %+v", d.roots)
	}
	if bound := d.AccessLogRoots[webLogPathKey(filepath.Join(dir, "access.log"))]; !slices.Contains(bound, root) {
		t.Errorf("location / root missing from inherited log binding: %+v", bound)
	}
}

func TestDiscoverMiddlewareReportsMissingInvalidAndOversizedSources(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.conf")
	invalid := middlewareFixture(t, dir, "applicationHost.config", "<configuration>")
	oversized := middlewareFixture(t, dir, "php.ini", "")
	if err := os.Truncate(oversized, middlewareConfigSize+1); err != nil {
		t.Fatal(err)
	}
	tracker := model.NewSourceTracker()
	d := discoverMiddleware([]middlewareConfig{{kind: "nginx", path: missing}, {kind: "iis", path: invalid}, {kind: "php", path: oversized}},
		tracker.Scope(model.DimPersistence, PartAudit))
	if len(d.roots)+len(d.directives) != 0 {
		t.Fatalf("invalid sources yielded configuration: %+v", d)
	}
	if !slices.Equal(d.ConfigFiles, []string{invalid}) {
		t.Errorf("readable malformed config should be retained for evidence: %v", d.ConfigFiles)
	}
	want := map[string]model.SourceState{missing: model.SourceNotFound, invalid: model.SourceHitLimit, oversized: model.SourceHitLimit}
	for _, status := range tracker.List() {
		if status.Status != want[status.Source] || strings.TrimSpace(status.Detail) == "" {
			t.Errorf("unexpected status %+v", status)
		}
		delete(want, status.Source)
	}
	if len(want) > 0 {
		t.Errorf("missing statuses: %v", want)
	}
}
