package middleware

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/model"
)

func TestJavaMiddlewareRejectsRemoteProcessRoots(t *testing.T) {
	for _, remote := range []string{`\\host\share\apps`, "//host/share/apps", `/\host\share\apps`} {
		for _, args := range [][]string{
			{"-Djboss.home.dir=" + remote},
			{"-Djboss.server.base.dir=" + remote},
			{"-Dweblogic.home=" + remote},
			{"weblogic.Server", "-Dweblogic.RootDirectory=" + remote},
			{"com.ibm.ws.runtime.WsServer", "-Duser.install.root=" + remote, "-Dwas.install.root=" + remote},
			{"weblogic.Server", "-Dweblogic.RootDirectory=relative"},
			{"com.ibm.ws.runtime.WsServer"},
		} {
			if got := javaMiddlewareProcessRoots(args, remote+"/bin"); len(got) != 0 {
				t.Fatalf("remote process root accepted: %+v", got)
			}
		}
	}
}

func TestWebLogicStageEmbeddedWAR(t *testing.T) {
	dir := t.TempDir()
	stage := filepath.Join(dir, "servers", "AdminServer", "stage")
	fixture := middlewareFixture(t, stage, "fixture.jsp", "fixture signature: runtime.getruntime")
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	entry, err := z.Create("WEB-INF/web.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte(`<web-app><filter><filter-class>test.FixtureShellFilter</filter-class></filter></web-app>`)); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	ear := filepath.Join(stage, "application.ear")
	writeWebshellZip(t, ear, webshellZipEntry{"modules/web.war", buf.String()}, webshellZipEntry{"invalid.war", "not a ZIP"})
	tracker := model.NewSourceTracker()
	scope := tracker.Scope(model.DimPersistence, PartAudit)
	roots := []javaMiddlewareRoot{{kind: javaWebLogic, dir: dir}}
	found := false
	for _, item := range auditJavaMiddleware(roots, scope, time.Now()) {
		if item.RiskLevel == model.RiskHigh && strings.Contains(item.Location, "application.ear!/modules/web.war!/WEB-INF/web.xml") {
			found = true
		}
	}
	if !found {
		t.Fatalf("staged EAR did not report embedded filter")
	}
	found = false
	for _, source := range tracker.List() {
		if source.Status == model.SourceHitLimit && strings.Contains(source.Source, "application.ear!/invalid.war") {
			found = true
		}
	}
	if !found {
		t.Fatalf("invalid embedded WAR not recorded: %+v", tracker.List())
	}
	got := collectWebshell(discoverWebshellRoots(nil, nil, roots, scope), webshellMaxFiles, scope)
	if len(got) != 1 || got[0].RiskLevel != model.RiskHigh || webLogPathKey(got[0].Command) != webLogPathKey(fixture) {
		t.Fatalf("staged WebRoot not scanned: %+v", got)
	}
}

func TestJavaMiddlewareAuditAndLogs(t *testing.T) {
	const wildConfig = `<server xmlns="urn:jboss:domain:20.0"><management><management-interfaces><http-interface AUTH><socket-binding http="management-http"/></http-interface></management-interfaces></management><interfaces><interface name="management"><inet-address value="${jboss.bind.address.management:127.0.0.1}"/></interface><interface name="public"><any-address/></interface></interfaces><socket-binding-group default-interface="public"><socket-binding name="management-http" interface="management"/></socket-binding-group></server>`
	for _, tc := range []struct {
		kind, prefix, config, clean, unsafe, deploy, log, benign, attack string
	}{
		{javaWildFly, "wildfly/standalone", "configuration/standalone.xml",
			strings.ReplaceAll(wildConfig, "AUTH", `http-authentication-factory="management-http-authentication"`), strings.ReplaceAll(wildConfig, "AUTH", ""),
			"deployments", "log/server.log", `127.0.0.1 - - [21/May/2025:01:02:03 +0000] "GET /example HTTP/1.1" 200 1`,
			`127.0.0.1 - - [21/May/2025:01:02:03 +0000] "POST /invoker/JMXInvokerServlet HTTP/1.1" 404 1`},
		{javaWebLogic, "oracle/user_projects/domains/base_domain", "config/config.xml",
			`<domain xmlns="http://xmlns.oracle.com/weblogic/domain"><production-mode-enabled>true</production-mode-enabled></domain>`,
			`<domain><production-mode-enabled>false</production-mode-enabled></domain>`,
			"autodeploy", "servers/AdminServer/logs/access.log", `#Fields: date time cs-method cs-uri sc-status
2025-05-21 01:02:03 GET /console/login/LoginForm.jsp 200`, `2025-05-21 01:02:03 GET /console/css/%252e%252e%252f 404`},
		{javaWebSphere, "WebSphere/AppServer/profiles/AppSrv01", "config/cells/TestCell/security.xml",
			`<security:Security xmlns:security="http://www.ibm.com/websphere/appserver/schemas/5.0/security.xmi" enabled="true"/>`,
			`<security:Security xmlns:security="http://www.ibm.com/websphere/appserver/schemas/5.0/security.xmi" enabled="false"/>`,
			"installedApps/TestCell", "logs/server1/SystemOut.log", `[5/21/25 01:02:03:234 UTC] SOAPConnector started`,
			`[5/21/25 01:02:03:234 UTC] SOAPConnector rejected java.io.InvalidClassException`},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			base := t.TempDir()
			root := javaMiddlewareRoot{kind: tc.kind, dir: filepath.Join(base, tc.prefix)}
			tr := model.NewSourceTracker()
			audit, logs := tr.Scope(model.DimPersistence, PartAudit), tr.Scope(model.DimLogAudit, PartServerLog)
			cfg := middlewareFixture(t, root.dir, tc.config, tc.clean)
			log := middlewareFixture(t, root.dir, tc.log, tc.benign)
			middlewareFixture(t, root.dir, filepath.Join(tc.deploy, "README.txt"), "")
			var boot string
			if tc.kind == javaWebLogic {
				boot = middlewareFixture(t, root.dir, "servers/AdminServer/security/boot.properties", "password={AES}fixture\n")
			}
			roots := []javaMiddlewareRoot{root}
			high := func(items []model.PersistenceItem) int {
				count := 0
				for _, item := range items {
					if item.RiskLevel == model.RiskHigh {
						count++
					}
				}
				return count
			}
			if got := auditJavaMiddleware(roots, audit, time.Now()); high(got) != 0 {
				t.Fatalf("clean audit: %+v", got)
			}
			if got := collectJavaMiddlewareLogs(roots, time.Time{}, logs); len(got) != 0 {
				t.Fatalf("clean logs: %+v", got)
			}
			for path, contents := range map[string]string{cfg: tc.unsafe, log: tc.attack} {
				if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			war := filepath.Join(root.dir, tc.deploy, "application.war")
			f, err := os.Create(war)
			if err != nil {
				t.Fatal(err)
			}
			z := zip.NewWriter(f)
			member, err := z.Create("WEB-INF/web.xml")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := member.Write([]byte(`<web-app><filter><filter-class>test.FixtureShellFilter</filter-class></filter></web-app>`)); err != nil {
				t.Fatal(err)
			}
			if err := z.Close(); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if boot != "" {
				if err := os.WriteFile(boot, []byte("password=FixtureOnlyNotForReporting\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.kind == javaWildFly {
				roots[0].managementBind = "0.0.0.0"
			}
			items := auditJavaMiddleware(roots, audit, time.Now())
			if high(items) < 2 {
				t.Fatalf("expected configuration and deployment findings: %+v", items)
			}
			if encoded, _ := json.Marshal(items); strings.Contains(string(encoded), "FixtureOnlyNotForReporting") {
				t.Fatal("boot password leaked")
			}
			if got := collectJavaMiddlewareLogs(roots, time.Time{}, logs); len(got) != 1 || got[0].RiskLevel != model.RiskHigh || got[0].Time == "" {
				t.Fatalf("expected one timestamped High from attack log: %+v", got)
			}
			for _, path := range []string{cfg, log} {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			tr = model.NewSourceTracker()
			auditJavaMiddleware(roots, tr.Scope(model.DimPersistence, PartAudit), time.Now())
			collectJavaMiddlewareLogs(roots, time.Time{}, tr.Scope(model.DimLogAudit, PartServerLog))
			want := map[string]bool{cfg: true, log: true}
			for _, s := range tr.List() {
				if want[s.Source] && s.Status == model.SourceHitLimit {
					delete(want, s.Source)
				}
			}
			if len(want) != 0 {
				t.Fatalf("unreadable sources not tracked: %v; statuses: %+v", want, tr.List())
			}
		})
	}
}

func TestJavaMiddlewareRoots(t *testing.T) {
	base := t.TempDir()
	wl := filepath.Join(base, "oracle")
	was := filepath.Join(base, "WebSphere")
	standalone := filepath.Join(base, "wildfly", "standalone")
	domain := filepath.Join(wl, "user_projects", "domains", "base_domain")
	profile := filepath.Join(was, "AppServer", "profiles", "AppSrv01")
	middlewareFixture(t, domain, "config/config.xml", "<domain/>")
	middlewareFixture(t, profile, "config/cells/TestCell/security.xml", "<Security/>")
	candidates := []javaMiddlewareRoot{{kind: javaWebLogic, dir: wl}, {kind: javaWebSphere, dir: was}, {kind: javaWildFly, dir: standalone}}
	candidates = append(candidates, javaMiddlewareProcessRoots([]string{"java", "-Djboss.server.base.dir=" + standalone, "-Djboss.bind.address.management=0.0.0.0"}, "")...)
	candidates = append(candidates, javaMiddlewareProcessRoots([]string{"java", "weblogic.Server", "-Dweblogic.home=" + filepath.Join(wl, "wlserver", "server")}, domain)...)
	candidates = append(candidates, javaMiddlewareProcessRoots([]string{"java", "com.ibm.ws.runtime.WsServer", "-Duser.install.root=" + profile}, "")...)
	want := map[string]string{domain: javaWebLogic, profile: javaWebSphere, standalone: javaWildFly}
	for _, root := range resolveJavaMiddlewareRoots(candidates, model.SourceScope{}) {
		if want[root.dir] != root.kind || root.kind == javaWildFly && root.managementBind != "0.0.0.0" {
			t.Fatalf("unexpected root: %+v", root)
		}
		delete(want, root.dir)
	}
	if len(want) != 0 {
		t.Fatalf("missing roots: %v", want)
	}
}
