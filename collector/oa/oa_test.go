package oa

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"guardian/model"
)

func oaTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		return real
	}
	return dir
}

func writeFixture(t *testing.T, base, rel, data string) string {
	t.Helper()
	path := join(base, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestOAProductAudit(t *testing.T) {
	cases := []struct {
		product, root, webshell, config, clean, tampered, logDir, endpoint string
		extra                                                              map[string]string
	}{
		{
			product: "泛微", root: "weaver/ecology", webshell: "filesystem/unexpected.jsp",
			config: "WEB-INF/web.xml", clean: `<web-app><!-- bsh.servlet.BshServlet --><servlet><servlet-class>weaver.Service</servlet-class></servlet></web-app>`,
			tampered: `<web-app><servlet><servlet-class>bsh.servlet.BshServlet</servlet-class></servlet></web-app>`,
			logDir:   "logs", endpoint: "/weaver/bsh.servlet.BshServlet",
			extra: map[string]string{
				"WEB-INF/prop/WeaverSecurity.properties": "isOpen=false",
				"WEB-INF/prop/weaver_security_rules.xml": `<rules enabled="false"/>`,
				"WEB-INF/prop/weaver_fix.properties":     "isFix=0",
				"conf/resin.conf":                        `<servlet-class>other.ShellServlet</servlet-class>`,
			},
		},
		{
			product: "致远", root: "Seeyon/A8/ApacheJetspeed/webapps/seeyon", webshell: "fileUpload/unexpected.jspx",
			config: "WEB-INF/web.xml", clean: `<web-app><servlet-mapping><servlet-name>Ajax</servlet-name><url-pattern>/ajax.do</url-pattern></servlet-mapping><security-constraint><web-resource-collection><url-pattern>/*</url-pattern></web-resource-collection><auth-constraint><role-name>user</role-name></auth-constraint></security-constraint></web-app>`,
			tampered: `<web-app><filter><filter-class>other.webshell.Filter</filter-class></filter></web-app>`,
			logDir:   "logs", endpoint: "/seeyon/htmlofficeservlet",
		},
		{
			product: "用友", root: "ufida/nchome/webapps/nc_web", webshell: "upload/unexpected.jsp",
			config: "WEB-INF/web.xml", clean: "<web-app/>",
			tampered: `<web-app><listener><listener-class>other.shell.Listener</listener-class></listener></web-app>`,
			logDir:   "logs", endpoint: "/servlet/~ic/bsh.servlet.BshServlet",
		},
		{
			product: "用友", root: "Chanjet/TPlusPro/WebSite", webshell: "images/unexpected.ashx",
			config: "Web.config", clean: `<configuration><system.web><customErrors mode="On"/></system.web></configuration>`,
			tampered: `<configuration><system.web><httpHandlers><add type="Other.Webshell"/></httpHandlers><customErrors mode="Off"/></system.web></configuration>`,
			logDir:   "logs", endpoint: "/tplus/SM/SetupAccount/Upload.aspx",
		},
		{
			product: "通达", root: "MYOA", webshell: "attach/unexpected.php",
			config: "bin/php.ini", clean: "allow_url_include=Off\n;auto_prepend_file=x.php",
			tampered: "auto_prepend_file = other.php\nallow_url_include = On",
			logDir:   "nginx/logs", endpoint: "/ispirit/interface/gateway.php",
			extra: map[string]string{"nginx/conf/nginx.conf": "server { location /attach/ { fastcgi_pass php; } }"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.root, func(t *testing.T) {
			base := oaTempDir(t)
			root := join(base, tc.root)
			path := writeFixture(t, root, tc.config, tc.clean)
			log := writeFixture(t, root, tc.logDir+"/access.log", clf("/index.html"))
			clean := newCheck(model.SourceScope{})
			apps := clean.discover([]string{base}, nil)
			found := false
			for _, app := range apps {
				found = found || app.root == root && app.product.name == tc.product
			}
			if !found {
				t.Fatalf("installation not discovered: %+v", apps)
			}
			clean.collect(apps)
			if len(clean.items) != 0 {
				t.Fatalf("clean findings: %+v", clean.items)
			}

			shell := writeFixture(t, root, tc.webshell, "ProcessBuilder")
			writeFixture(t, root, tc.config, tc.tampered)
			writeFixture(t, root, tc.logDir+"/access.log", clf(tc.endpoint))
			wantHigh := map[string]bool{path: true, shell: true}
			for file, data := range tc.extra {
				wantHigh[writeFixture(t, root, file, data)] = true
			}
			tracker := model.NewSourceTracker()
			c := newCheck(tracker.Scope(model.DimPersistence, Part))
			c.collect(c.discover([]string{base}, nil))
			hasLog := false
			for _, item := range c.items {
				if item.RiskLevel == model.RiskHigh {
					delete(wantHigh, item.Location)
				}
				hasLog = hasLog || item.Location == log && strings.Contains(item.Name, "敏感端点")
			}
			if len(wantHigh) != 0 || !hasLog {
				t.Fatalf("missing high findings %v or log finding %v: got %+v", wantHigh, hasLog, c.items)
			}
		})
	}
}

func clf(endpoint string) string {
	return `192.0.2.1 - - [18/Jun/2026:13:55:36 +0800] "GET ` + endpoint + ` HTTP/1.1" 200 13` + "\n"
}

func TestOANoInstallation(t *testing.T) {
	tracker := model.NewSourceTracker()
	c := newCheck(tracker.Scope(model.DimPersistence, Part))
	if apps := c.discover([]string{t.TempDir()}, nil); len(apps) != 0 {
		t.Fatalf("unexpected installations: %+v", apps)
	}
	c.collect(nil)
	if len(c.items) != 0 || !hasStatus(tracker, "OA/财务系统安装目录", model.SourceNotFound) {
		t.Fatalf("unexpected empty scan: %+v / %+v", c.items, tracker.List())
	}
}

func TestOAUnreadableInput(t *testing.T) {
	base := oaTempDir(t)
	root := join(base, "ecology")
	config := writeFixture(t, root, "WEB-INF/web.xml", "<web-app/>")
	log := writeFixture(t, root, "logs/access.log.gz", "not a gzip stream")
	tracker := model.NewSourceTracker()
	c := newCheck(tracker.Scope(model.DimPersistence, Part))
	if err := os.Chmod(config, 0000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(config, 0600)
	probe, err := os.Open(config)
	if err == nil {
		probe.Close()
		// Keep the integration assertion usable when running as root or on Windows.
		denied := join(root, "weaver.properties")
		if err := os.Mkdir(denied, 0700); err != nil {
			t.Fatal(err)
		}
		config = denied
	} else if !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
	c.collect(c.discover([]string{base}, nil))
	for _, path := range []string{config, log} {
		if !hasStatus(tracker, path, model.SourceNoPermission) || hasStatus(tracker, path, model.SourceRead) {
			t.Errorf("unreadable source reported incorrectly: %s: %+v", path, tracker.List())
		}
	}
	if len(c.items) != 0 {
		t.Fatalf("read errors are not compromise: %+v", c.items)
	}
}

func TestOAExplicitAndProcessLocations(t *testing.T) {
	base := oaTempDir(t)
	hint := join(base, "Custom")
	writeFixture(t, hint, "WEB-INF/web.xml", "<web-app/>")
	c := newCheck(model.SourceScope{})
	if apps := c.discover(nil, map[int][]string{0: {hint}}); len(apps) != 1 || apps[0].root != hint {
		t.Fatalf("explicit root not discovered: %+v", apps)
	}
	tomcat := join(base, "application-server")
	app := join(tomcat, "webapps/seeyon")
	writeFixture(t, app, "WEB-INF/web.xml", "<web-app/>")
	var roots []string
	addProcessPath(&roots, "-Dcatalina.base="+tomcat)
	c = newCheck(model.SourceScope{})
	if apps := c.discover(roots, nil); len(apps) != 1 || !strings.EqualFold(apps[0].root, app) {
		t.Fatalf("%s process root not discovered: %+v via %v", runtime.GOOS, apps, roots)
	}
}

func TestOACustomResinHome(t *testing.T) {
	base := oaTempDir(t)
	conf := writeFixture(t, base, "conf/resin.xml", `<servlet-class>other.ShellServlet</servlet-class>`)
	log := writeFixture(t, base, "log/access.log", clf("/weaver/bsh.servlet.BshServlet"))
	writeFixture(t, base, "webapps/ecology/WEB-INF/web.xml", "<web-app/>")
	var roots []string
	addProcessPath(&roots, "-Dresin.home="+base)
	c := newCheck(model.SourceScope{})
	apps := c.discover(roots, nil)
	if len(apps) != 2 {
		t.Fatalf("wanted runtime and application roots: %+v", apps)
	}
	c.collect(apps)
	paths := make(map[string]bool)
	for _, item := range c.items {
		paths[item.Location] = true
	}
	if !paths[conf] || !paths[log] {
		t.Fatalf("Resin home configuration or log skipped: %+v", c.items)
	}
}

func TestOAResinHomeRequiresWeaverEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, config string
		want         int
	}{
		{"standalone", `<resin><web-app root-directory="webapps/example"/></resin>`, 0},
		{"comment only", `<resin><!-- former weaver deployment --></resin>`, 0},
		{"Weaver reference", `<resin><web-app root-directory="/apps/Weaver/ecology"/></resin>`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := oaTempDir(t)
			writeFixture(t, base, "conf/resin.conf", tc.config)
			writeFixture(t, base, "WEB-INF/web.xml", "<web-app/>")
			var roots []string
			addProcessPath(&roots, "-Dresin.home="+base)
			c := newCheck(model.SourceScope{})
			for _, hints := range []map[int][]string{nil, {0: {base}}} {
				apps := c.discover(roots, hints)
				if len(apps) != tc.want || tc.want == 1 && apps[0].product.name != "泛微" {
					t.Fatalf("wanted %d Weaver installations, got %+v (hints: %v)", tc.want, apps, hints)
				}
			}
		})
	}
}

func TestOAResinHomeWithNumberedWeaverPatch(t *testing.T) {
	base := oaTempDir(t)
	writeFixture(t, base, "conf/resin.xml", "<resin/>")
	patch := writeFixture(t, base, "WEB-INF/prop/weaver_fix_001.properties", "isFix=0")
	log := writeFixture(t, base, "log/access.log", clf("/weaver/bsh.servlet.BshServlet"))
	var roots []string
	addProcessPath(&roots, "-Dresin.home="+base)
	c := newCheck(model.SourceScope{})
	c.collect(c.discover(roots, nil))
	want := map[string]bool{patch: true, log: true}
	for _, item := range c.items {
		delete(want, item.Location)
	}
	if len(want) != 0 {
		t.Fatalf("patch marker did not lead to auditing %v: %+v", want, c.items)
	}
}

func TestOALogLookback(t *testing.T) {
	base := oaTempDir(t)
	writeFixture(t, base, "WEB-INF/web.xml", "<web-app/>")
	row := func(when time.Time, endpoint string) string {
		return `192.0.2.1 - - [` + when.Format("02/Jan/2006:15:04:05 -0700") + `] "GET ` + endpoint + ` HTTP/1.1" 200 13` + "\n"
	}
	now := time.Now()
	log := writeFixture(t, base, "logs/access.log",
		row(now.AddDate(0, 0, -14), "/weaver/bsh.servlet.BshServlet")+
			row(now, "/weaver/weaver.common.Ctrl"))
	t.Setenv("ECOLOGY_HOME", base)
	local := func(items []model.PersistenceItem) []model.PersistenceItem {
		var hits []model.PersistenceItem
		for _, item := range items {
			if item.Location == log {
				hits = append(hits, item)
			}
		}
		return hits
	}
	if hits := local(CollectOACompromiseWithin(1)); len(hits) != 1 ||
		!strings.Contains(strings.Join(hits[0].RiskReasons, " "), "weaver.common.ctrl") {
		t.Fatalf("expected only the recent hit: %+v", hits)
	}
	if hits := local(CollectOACompromise()); len(hits) != 2 {
		t.Fatalf("expected both hits without a lookback: %+v", hits)
	}
}

func hasStatus(tracker *model.SourceTracker, path string, state model.SourceState) bool {
	for _, s := range tracker.List() {
		if s.Source == path && s.Status == state {
			return true
		}
	}
	return false
}

func TestCredentialAudit(t *testing.T) {
	for _, tc := range []struct {
		base, data string
		want       bool
	}{
		{"weaver.properties", "jdbc.password = ${SECRET}", false},
		{"datasourcectp.properties", "db.password=\"123456\" # weak", true},
		{"prop.xml", `<!-- <password>123456</password> --><password>{AES}value</password>`, false},
		{"prop.xml", `<property key="db.password" value="TestCredentials0123"/>`, true},
	} {
		if got := hasPlainCredential(tc.base, tc.data); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.base, got, tc.want)
		}
	}
}

func TestAttachmentRouting(t *testing.T) {
	if attachmentPHP("server { location ^~ /attach/ { deny all; } location ~ \\.php$ { fastcgi_pass php; } } # /attach/") {
		t.Fatal("unrelated PHP handler attributed to attachment location")
	}
	if !attachmentPHP("server { location /attach/ { location ~ \\.php$ { fastcgi_pass php; } } }") {
		t.Fatal("nested attachment PHP handler not detected")
	}
	if !attachmentPHP(`server { location /attach/ { deny all; } location ~ \.php$ { fastcgi_pass php; } }`) {
		t.Fatal("sibling PHP regex overrides an ordinary attachment prefix")
	}
	if attachmentPHP(`server { location /attach/ {} location ~ ^/attach/.*\.php$ { return 403; } location ~ \.php$ { fastcgi_pass php; } }`) {
		t.Fatal("earlier attachment-specific PHP denial should win")
	}
	if attachmentPHP(`server { location /attach/ {} } server { location ~ \.php$ { fastcgi_pass php; } }`) {
		t.Fatal("locations in different servers cannot override each other")
	}
	if !attachmentPHP(`server { location /attach/ { allow 192.0.2.0/24; deny all; fastcgi_pass php; } }`) {
		t.Fatal("clients allowed before a catch-all denial can still reach FastCGI")
	}
	if attachmentPHP(`server { location /attach/ { deny all; allow 192.0.2.0/24; fastcgi_pass php; } }`) {
		t.Fatal("a catch-all denial before an allow still blocks FastCGI")
	}
}

func TestSeeyonExactUnauthenticatedConstraint(t *testing.T) {
	const mapping = `<servlet-mapping><servlet-name>Ajax</servlet-name><url-pattern>/ajax.do</url-pattern></servlet-mapping>`
	const catchAll = `<security-constraint><web-resource-collection><url-pattern>/*</url-pattern></web-resource-collection><auth-constraint><role-name>user</role-name></auth-constraint></security-constraint>`
	const exact = `<security-constraint><web-resource-collection><url-pattern>/ajax.do</url-pattern></web-resource-collection></security-constraint>`
	for _, tc := range []struct {
		constraints string
		want        int
	}{{catchAll, 0}, {catchAll + exact, 1}, {exact + catchAll, 1}} {
		c := newCheck(model.SourceScope{})
		c.auditWebXML(installation{product: &products[1]}, "web.xml", "<web-app>"+mapping+tc.constraints+"</web-app>")
		if len(c.items) != tc.want {
			t.Fatalf("got %+v, want %d findings for %s", c.items, tc.want, tc.constraints)
		}
	}
}
