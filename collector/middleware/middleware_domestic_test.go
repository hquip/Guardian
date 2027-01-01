package middleware

import (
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

func domesticAssertState(t *testing.T, tracker *model.SourceTracker, source string, state model.SourceState) {
	t.Helper()
	for _, s := range tracker.List() {
		if s.Source == source && s.Status == state {
			return
		}
	}
	t.Errorf("no %s coverage status for %s", state, source)
}

func domesticAssertFinding(t *testing.T, items []model.PersistenceItem, path, title string, risk model.RiskLevel) {
	t.Helper()
	for _, i := range items {
		if i.Location == path && strings.HasSuffix(i.Name, " "+title) && i.RiskLevel == risk {
			return
		}
	}
	t.Errorf("no %s finding for %s at %s: %+v", risk, title, path, items)
}

func TestDomesticMiddlewareClean(t *testing.T) {
	for _, kind := range []string{"tongweb", "bes"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			config := middlewareFixture(t, root, "conf/tongweb.xml", `<tongweb><virtual-host name="localhost">
				<valve class-name="com.tongweb.catalina.valves.RemoteIpValve"/>
				<access-log enabled="false" directory="not-active"/>
			</virtual-host></tongweb>`)
			if kind == "bes" {
				config = middlewareFixture(t, root, "conf/server.xml", `<Server><Service><Engine><Host appBase="webapps">
					<Valve className="org.apache.catalina.valves.AccessLogValve" directory="logs"/>
				</Host></Engine></Service></Server>`)
			}
			middlewareFixture(t, root, "conf/web.xml", `<web-app><servlet><servlet-class>org.apache.jasper.servlet.JspServlet</servlet-class></servlet></web-app>`)
			middlewareFixture(t, root, "conf/tomcat-users.xml", `<tomcat-users><user username="admin" password="${MANAGED_PASSWORD}" roles="manager-gui"/>
				<user username="guest" password="guest" roles="guest"/></tomcat-users>`)
			middlewareFixture(t, root, "bin/startserver.sh", "# -javaagent:/tmp/ignored.jar\nJAVA_OPTS='-Xmx2g -javaagent:/opt/telemetry/apm.jar'\n")
			log := middlewareFixture(t, root, "logs/access_log.2026.log", "")
			war := middlewareFixture(t, root, "webapps/example.war", "")
			writeWebshellZip(t, war, webshellZipEntry{"WEB-INF/web.xml", "<web-app/>"})
			tracker := model.NewSourceTracker()
			d := discoverMiddleware([]middlewareConfig{{kind: kind, path: config}}, tracker.Scope(model.DimPersistence, PartAudit))
			if items := auditMiddleware(d); len(items) != 0 {
				t.Errorf("clean config caused findings: %+v", items)
			}
			if !slices.Contains(d.accessLogs, log) {
				t.Errorf("missing access log %s in %v", log, d.accessLogs)
			}
			domesticAssertState(t, tracker, config, model.SourceRead)
			domesticAssertState(t, tracker, war+"!/WEB-INF/web.xml", model.SourceRead)
		})
	}
}

func TestTongWebMiddlewareEvidence(t *testing.T) {
	root := t.TempDir()
	config := middlewareFixture(t, root, "conf/tongweb.xml", `<tongweb>
		<virtual-host name="example.test" aliases="other.test" app-base="autodeploy" accesslog-enabled="true" accesslog-dir="example">
			<web-app location="custom-app" context-root="/custom"/>
			<web-app location="external.war" context-root="/external"/>
			<access-log directory="other-logs" prefix="requests-" suffix=".txt"/>
			<valve clazz="fixture.WebshellValve"/><filter class-name="fixture.ShellFilter"/>
		</virtual-host>
	</tongweb>`)
	app := middlewareFixture(t, root, "custom-app/WEB-INF/web.xml", `<web-app>
		<filter><filter-class>fixture.ShellFilter</filter-class></filter>
		<servlet><servlet-class>fixture.ShellServlet</servlet-class></servlet>
		<listener><listener-class>fixture.ShellListener</listener-class></listener>
	</web-app>`)
	war := middlewareFixture(t, root, "autodeploy/memshell.war", "")
	writeWebshellZip(t, war, webshellZipEntry{"WEB-INF/web.xml", `<web-app><filter><filter-class>fixture.ShellFilter</filter-class></filter></web-app>`})
	external := middlewareFixture(t, root, "external.war", "")
	writeWebshellZip(t, external, webshellZipEntry{"public/fragment.jspf", "fixture signature: runtime.getruntime"})
	const secret = "fixture-private-credentials"
	users := middlewareFixture(t, root, "conf/security/users.xml", `<users><user username="thanos" password="thanos123.com"/>
		<user username="twns" password="twns123.com"/><user><name>other</name><password>`+secret+`</password></user></users>`)
	start := middlewareFixture(t, root, "bin/startserver.sh", `JAVA_OPTS='-javaagent:"/tmp/agent package.jar"=token=`+secret+`'`)
	access := middlewareFixture(t, root, "other-logs/requests-01.txt", "20261231120000001 /webshell.jsp GET 192.0.2.20 0\n")
	server := middlewareFixture(t, root, "logs/tongweb.main.log.1", "webshell fixture alert\n")
	standardLog := middlewareFixture(t, root, "logs/access/access_log.admin.26.12.31.12.txt", "")
	hostLog := middlewareFixture(t, root, "logs/access/example/access_log.example.txt", "")
	t.Setenv("TONGWEB_HOME", root)
	tracker := model.NewSourceTracker()
	d := discoverMiddleware(defaultDomesticMiddlewareConfigs(), tracker.Scope(model.DimPersistence, PartAudit))
	items := auditMiddleware(d)
	domesticAssertFinding(t, items, config, "valve", model.RiskHigh)
	domesticAssertFinding(t, items, config, "filter", model.RiskHigh)
	for _, tag := range []string{"filter-class", "servlet-class", "listener-class"} {
		domesticAssertFinding(t, items, app, "WEB-INF "+tag, model.RiskHigh)
	}
	domesticAssertFinding(t, items, war, "可疑自动部署 WAR", model.RiskHigh)
	domesticAssertFinding(t, items, war+"!/WEB-INF/web.xml", "WEB-INF filter-class", model.RiskHigh)
	domesticAssertFinding(t, items, users, "弱口令管理账号", model.RiskHigh)
	domesticAssertFinding(t, items, users, "疑似明文口令管理账号", model.RiskMedium)
	domesticAssertFinding(t, items, start, "可疑 JVM 代理", model.RiskHigh)
	if raw, err := json.Marshal(items); err != nil || strings.Contains(string(raw), secret) || strings.Contains(string(raw), "thanos123.com") || strings.Contains(string(raw), "twns123.com") {
		t.Fatal("credential or JVM option data leaked into findings")
	}
	appRoot := middlewareRoot{filepath.Join(root, "custom-app"), "/custom"}
	if !slices.Contains(d.roots, appRoot) || !slices.Contains(d.accessLogHosts[webLogPathKey(access)]["other.test"], appRoot) ||
		!slices.Contains(d.accessLogs, standardLog) || !slices.Contains(d.accessLogs, hostLog) || !slices.Contains(d.tomcatLogs, server) {
		t.Errorf("missing TongWeb routing or logs: roots %v, access %v, server %v", d.roots, d.accessLogs, d.tomcatLogs)
	}
	hits := collectWebAccessLog(0, []string{access}, d.roots, model.SourceScope{}, d.AccessLogRoots, d.accessLogHosts)
	if len(hits) != 1 || hits[0].ClientIP != "192.0.2.20" {
		t.Errorf("TongWeb default access-log record was not analyzed: %+v", hits)
	}
	if hits := collectWebServerLogs(0, d, nil, nil, model.SourceScope{}); len(hits) != 1 {
		t.Errorf("TongWeb server-log marker was not analyzed: %+v", hits)
	}
	resolved, err := filepath.EvalSymlinks(external)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range CollectWebshell() {
		if shared.PathKey(item.Command) == shared.PathKey(resolved) {
			return
		}
	}
	t.Error("the public webshell collector did not scan TongWeb's explicitly configured WAR")
}

func TestDomesticWebshellScansLinkedApplication(t *testing.T) {
	root, target := t.TempDir(), t.TempDir()
	middlewareFixture(t, root, "conf/tongweb.xml", "<tongweb/>")
	middlewareFixture(t, target, "WEB-INF/web.xml", "<web-app/>")
	script := middlewareFixture(t, target, "fixture.jsp", "fixture signature: runtime.getruntime")
	link := filepath.Join(root, "deployment", "linked")
	if err := os.MkdirAll(filepath.Dir(link), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("directory symlinks unavailable: %v", err)
	}
	script, err := filepath.EvalSymlinks(script)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TONGWEB_HOME", root)
	for _, item := range CollectWebshell() {
		if shared.PathKey(item.Command) == shared.PathKey(script) {
			return
		}
	}
	t.Error("the webshell collector did not scan the linked deployment")
}

func TestBESMiddlewareEvidence(t *testing.T) {
	root := t.TempDir()
	server := middlewareFixture(t, root, "conf/server.xml", `<Server><Service><Engine><Host name="app.test" appBase="bes serving">
		<Context path="/custom" docBase="customapp"/>
		<Context path="/instance" docBase="${com.bes.instanceRoot}/instance-app"/>
		<Valve className="org.apache.catalina.valves.AccessLogValve" directory="other logs" prefix="trace." suffix=".log"/>
	</Host></Engine></Service></Server>`)
	native := middlewareFixture(t, root, "conf/server.config", `<bes-server>
		<hotdeploy-config directory="${com.bes.instanceRoot}/live" enabled="true"/>
		<jvm-options>-agentpath:/dev/shm/fixture.so</jvm-options>
	</bes-server>`)
	app := middlewareFixture(t, root, "bes serving/customapp/WEB-INF/web.xml", `<web-app><servlet>
		<servlet-class>fixture.CmdServlet</servlet-class></servlet></web-app>`)
	instanceApp := middlewareFixture(t, root, "instance-app/WEB-INF/web.xml", `<web-app><filter>
		<filter-class>fixture.ShellFilter</filter-class></filter></web-app>`)
	war := middlewareFixture(t, root, "live/webshell.war", "")
	writeWebshellZip(t, war, webshellZipEntry{"WEB-INF/web.xml", `<web-app><listener><listener-class>fixture.ShellListener</listener-class></listener></web-app>`})
	users := middlewareFixture(t, root, "conf/admin-users.xml", `<admin-users><user name="admin" password="B#2008_2108#bes"/></admin-users>`)
	start := middlewareFixture(t, root, "bin/besenv.sh", `JVM_OPTS="-javaagent:C:\Windows\Temp\fixture.jar"`)
	access := middlewareFixture(t, root, "other logs/trace.1.log", "")
	serverLog := middlewareFixture(t, root, "logs/server.log.1", "")
	t.Setenv("BES_INSTANCE_HOME", root)
	tracker := model.NewSourceTracker()
	d := discoverMiddleware(defaultDomesticMiddlewareConfigs(), tracker.Scope(model.DimPersistence, PartAudit))
	items := auditMiddleware(d)
	domesticAssertFinding(t, items, app, "WEB-INF servlet-class", model.RiskHigh)
	domesticAssertFinding(t, items, instanceApp, "WEB-INF filter-class", model.RiskHigh)
	domesticAssertFinding(t, items, war+"!/WEB-INF/web.xml", "WEB-INF listener-class", model.RiskHigh)
	domesticAssertFinding(t, items, war, "可疑自动部署 WAR", model.RiskHigh)
	domesticAssertFinding(t, items, users, "弱口令管理账号", model.RiskHigh)
	domesticAssertFinding(t, items, native, "可疑 JVM 代理", model.RiskHigh)
	domesticAssertFinding(t, items, start, "可疑 JVM 代理", model.RiskHigh)
	appRoot := middlewareRoot{filepath.Join(root, "bes serving", "customapp"), "/custom"}
	instanceRoot := middlewareRoot{filepath.Join(root, "instance-app"), "/instance"}
	if !slices.Contains(d.AccessLogRoots[webLogPathKey(access)], instanceRoot) {
		t.Errorf("missing BES instance-relative Context: %v", d.roots)
	}
	if !slices.Contains(d.roots, appRoot) || !slices.Contains(d.AccessLogRoots[webLogPathKey(access)], appRoot) ||
		!slices.Contains(d.accessLogs, access) || !slices.Contains(d.tomcatLogs, serverLog) {
		t.Errorf("missing BES routing or logs: roots %v, access %v, server %v", d.roots, d.accessLogs, d.tomcatLogs)
	}
	domesticAssertState(t, tracker, server, model.SourceRead)
	domesticAssertState(t, tracker, native, model.SourceRead)
}

func TestDomesticDisabledAutodeploymentStillInspectsWARs(t *testing.T) {
	for _, fixture := range []struct{ name, kind, path, config string }{
		{"TongWeb virtual host", "tongweb", "tongweb.xml", `<tongweb><virtual-host name="localhost" auto-deploy="false"/></tongweb>`},
		{"TongWeb autodeploy", "tongweb", "tongweb.xml", `<tongweb><autodeploy enabled="false" directory="custom"/></tongweb>`},
		{"BES hotdeploy", "bes", "server.config", `<bes-server><hotdeploy-config enabled="false" directory="hotdeploy"/></bes-server>`},
		{"BES host", "bes", "server.xml", `<Server><Service><Engine><Host autoDeploy="false"/></Engine></Service></Server>`},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			root := t.TempDir()
			config := middlewareFixture(t, root, "conf/"+fixture.path, fixture.config)
			war := middlewareFixture(t, root, "autodeploy/webshell.war", "")
			writeWebshellZip(t, war, webshellZipEntry{"WEB-INF/web.xml", "<web-app><listener><listener-class>fixture.ShellListener</listener-class></listener></web-app>"})
			items := auditMiddleware(discoverMiddleware([]middlewareConfig{{kind: fixture.kind, path: config}}, model.SourceScope{}))
			domesticAssertFinding(t, items, war+"!/WEB-INF/web.xml", "WEB-INF listener-class", model.RiskHigh)
			for _, item := range items {
				if strings.HasSuffix(item.Name, " 可疑自动部署 WAR") {
					t.Errorf("disabled automatic deployment emitted a finding: %+v", item)
				}
			}
		})
	}
}

func TestBESAutodeploymentRemainsEnabledWithMixedHosts(t *testing.T) {
	for _, host := range []struct{ name, setting string }{
		{"explicit", ` autoDeploy="true"`},
		{"default", ""},
	} {
		t.Run(host.name, func(t *testing.T) {
			root := t.TempDir()
			config := middlewareFixture(t, root, "conf/server.xml", `<Server>
				<Service><Engine><Host name="disabled" autoDeploy="false"/></Engine></Service>
				<Service><Engine><Host name="enabled"`+host.setting+`/></Engine></Service>
			</Server>`)
			war := middlewareFixture(t, root, "autodeploy/webshell.war", "")
			writeWebshellZip(t, war, webshellZipEntry{"WEB-INF/web.xml", "<web-app/>"})
			items := auditMiddleware(discoverMiddleware([]middlewareConfig{{kind: "bes", path: config}}, model.SourceScope{}))
			domesticAssertFinding(t, items, war, "可疑自动部署 WAR", model.RiskHigh)
		})
	}
}

func TestBESStartupIgnoresXMLComments(t *testing.T) {
	root := t.TempDir()
	config := middlewareFixture(t, root, "conf/server.config", `<bes-server>
		<!--
		<jvm-options>-javaagent:/tmp/ignored.jar</jvm-options>
		--> <jvm-options>-agentpath:/dev/shm/fixture.so</jvm-options>
	</bes-server>`)
	items := auditMiddleware(discoverMiddleware([]middlewareConfig{{kind: "bes", path: config}}, model.SourceScope{}))
	domesticAssertFinding(t, items, config, "可疑 JVM 代理", model.RiskHigh)
	for _, item := range items {
		if item.Command == "-javaagent" {
			t.Errorf("commented-out agent emitted a finding: %+v", item)
		}
	}
}

func TestDomesticMiddlewareUnreadSources(t *testing.T) {
	root := t.TempDir()
	cfg := middlewareFixture(t, root, "conf/tongweb.xml", "<unclosed>")
	badWAR := middlewareFixture(t, root, "webapps/bad.war", "not a WAR")
	logs := middlewareFixture(t, root, "logs", "")
	start := filepath.Join(root, "bin", "startserver.sh")
	tracker := model.NewSourceTracker()
	d := discoverMiddleware([]middlewareConfig{{kind: "tongweb", path: cfg}}, tracker.Scope(model.DimPersistence, PartAudit))
	domesticAssertState(t, tracker, cfg, model.SourceHitLimit)
	domesticAssertState(t, tracker, badWAR+"!/WEB-INF/web.xml", model.SourceHitLimit)
	domesticAssertState(t, tracker, logs, model.SourceNoPermission)
	domesticAssertState(t, tracker, start, model.SourceNotFound)
	if items := auditMiddleware(d); len(items) != 0 {
		t.Errorf("unread evidence caused findings: %+v", items)
	}
}

func TestDomesticMiddlewarePermissionDenied(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("chmod fixture requires an unprivileged POSIX user")
	}
	root := t.TempDir()
	cfg := middlewareFixture(t, root, "conf/server.xml", "<Server/>")
	war := middlewareFixture(t, root, "deployments/example.war", "")
	start := middlewareFixture(t, root, "bin/startserver.sh", "")
	log := middlewareFixture(t, root, "logs/server.log", "")
	for _, p := range []string{cfg, war, start, filepath.Dir(log)} {
		if err := os.Chmod(p, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0700) })
	}
	tracker := model.NewSourceTracker()
	d := discoverMiddleware([]middlewareConfig{{kind: "bes", path: cfg}}, tracker.Scope(model.DimPersistence, PartAudit))
	for _, p := range []string{cfg, war + "!/WEB-INF/web.xml", start, filepath.Dir(log)} {
		domesticAssertState(t, tracker, p, model.SourceNoPermission)
	}
	if items := auditMiddleware(d); len(items) != 0 {
		t.Errorf("permission-denied sources caused findings: %+v", items)
	}
}
