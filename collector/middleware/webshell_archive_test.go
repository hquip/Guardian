package middleware

import (
	"archive/zip"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

type webshellZipEntry struct {
	name string
	data string
}

func writeWebshellZip(t *testing.T, file string, entries ...webshellZipEntry) {
	t.Helper()
	f, err := os.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z := zip.NewWriter(f)
	for _, entry := range entries {
		header := zip.FileHeader{Name: entry.name, Method: zip.Deflate, Modified: time.Now()}
		w, err := z.CreateHeader(&header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(entry.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
}

func testConstantPool(tokens ...string) []byte {
	data := []byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52, 0, byte(len(tokens) + 1)}
	for _, token := range tokens {
		data = binary.BigEndian.AppendUint16(append(data, 1), uint16(len(token)))
		data = append(data, token...)
	}
	return data
}

func TestWebshellDiscoveredRoots(t *testing.T) {
	tmp := t.TempDir()
	nginxRoot := filepath.Join(tmp, "custom site")
	wildFly := filepath.Join(tmp, "wildfly", "standalone")
	webLogic := filepath.Join(tmp, "domain")
	webSphere := filepath.Join(tmp, "profile")
	paths := []string{
		filepath.Join(nginxRoot, "fixture.php"),
		filepath.Join(wildFly, "deployments", "example.war", "fixture.jsp"),
		filepath.Join(webLogic, "servers", "AdminServer", "upload", "example.war", "fixture.jsp"),
		filepath.Join(webSphere, "installedApps", "cell", "example.ear", "example.war", "fixture.jsp"),
	}
	for _, path := range paths {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("fixture signature: runtime.getruntime"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	config := filepath.Join(tmp, "nginx.conf")
	data := fmt.Sprintf("http { server { root \"%s\"; location /duplicate { alias \"%s\"; } } }",
		filepath.ToSlash(nginxRoot), filepath.ToSlash(nginxRoot))
	if err := os.WriteFile(config, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	tracker := model.NewSourceTracker()
	scope := tracker.Scope(model.DimPersistence, "Webshell 扫描")
	bad := filepath.Join(tmp, "missing.conf")
	roots := discoverWebshellRoots(WebRoots, []middlewareConfig{{kind: "nginx", path: config}, {kind: "nginx", path: bad}},
		[]javaMiddlewareRoot{{javaWildFly, wildFly, ""}, {javaWebLogic, webLogic, ""}, {javaWebSphere, webSphere, ""}}, scope)
	items := collectWebshell(roots[len(WebRoots):], webshellMaxFiles, scope)
	if len(items) != len(paths) {
		t.Fatalf("expected exactly %d findings, got %+v", len(paths), items)
	}
	want := map[string]bool{}
	for _, path := range paths {
		want[webLogPathKey(path)] = true
	}
	for _, item := range items {
		key := webLogPathKey(item.Command)
		if !want[key] || item.RiskLevel != model.RiskHigh {
			t.Fatalf("unexpected webshell finding: %+v", item)
		}
		delete(want, key)
	}
	configRead, missing, rootReads := false, false, 0
	for _, source := range tracker.List() {
		switch webLogPathKey(source.Source) {
		case webLogPathKey(config):
			configRead = source.Status == model.SourceRead
		case webLogPathKey(bad):
			missing = source.Status == model.SourceNotFound
		case webLogPathKey(nginxRoot):
			if source.Status == model.SourceRead {
				rootReads++
			}
		}
	}
	if !configRead || !missing || rootReads != 1 {
		t.Fatalf("unexpected source coverage: %+v", tracker.List())
	}
}

func TestWebshellArchiveFindings(t *testing.T) {
	dir := t.TempDir()
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	war, jar := filepath.Join(dir, "app.war"), filepath.Join(dir, "classes.jar")
	writeWebshellZip(t, war, webshellZipEntry{"public/fragment.jspf", "fixture signature: runtime.getruntime"})
	writeWebshellZip(t, jar, webshellZipEntry{"WEB-INF/classes/Example.class", string(testConstantPool("java/lang/Runtime", "exec"))})
	writeWebshellZip(t, filepath.Join(dir, "clean.jar"), webshellZipEntry{"WEB-INF/classes/Clean.class", string(testConstantPool("java/lang/String"))})
	tracker := model.NewSourceTracker()
	var items []model.PersistenceItem
	shared.WithSourceTracker(tracker, func() {
		items = collectWebshell([]string{dir, filepath.Join(dir, "missing")}, webshellMaxFiles, shared.SourceFor(model.DimPersistence, "Webshell 扫描"))
	})
	if len(items) != 2 {
		t.Fatalf("expected two archivable findings, got %+v", items)
	}
	found := make(map[string]string)
	for _, item := range items {
		if item.Category != "Webshell" {
			t.Errorf("unexpected category: %q", item.Category)
		}
		if info, err := os.Stat(item.Command); err != nil || item.ModUnix != info.ModTime().Unix() {
			t.Errorf("archive mtime not retained: %+v, stat error: %v", item, err)
		}
		found[item.Command] = strings.Join(item.RiskReasons, " ")
	}
	if !strings.Contains(found[war], "public/fragment.jspf") || !strings.Contains(found[jar], "常量池") {
		t.Errorf("archive findings missing or not isolating outer paths: %+v", items)
	}
	states := make(map[string]model.SourceState)
	for _, status := range tracker.List() {
		if status.Dimension != model.DimPersistence || status.Part != "Webshell 扫描" {
			t.Errorf("invalid status scope: %+v", status)
		}
		states[status.Source] = status.Status
	}
	if states[war] != model.SourceRead || states[jar] != model.SourceRead || states[filepath.Join(dir, "missing")] != model.SourceNotFound {
		t.Errorf("unexpected statuses: %v", states)
	}
	if _, hit := webshellClassHit(testConstantPool("java/lang/Runtime", "exec"), false); hit != "" {
		t.Errorf("weak references matched stale class: %q", hit)
	}
	if score, _ := webshellClassHit(testConstantPool("BehinderFilter"), false); score != 60 {
		t.Errorf("known family did not match in stale class, score %d", score)
	}
	if _, hit := webshellClassHit(testConstantPool("BehinderFilter")[:14], true); hit != "" {
		t.Errorf("truncated class matched: %q", hit)
	}
}

func TestWebshellArchivesRespectLimits(t *testing.T) {
	dir := t.TempDir()
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	sizeBomb := filepath.Join(dir, "large-entry.war")
	countBomb := filepath.Join(dir, "many-entries.jar")
	bad := filepath.Join(dir, "bad.jar")
	writeWebshellZip(t, sizeBomb,
		webshellZipEntry{"large.jsp", "eval(" + strings.Repeat("x", webshellMaxEntry)},
		webshellZipEntry{"other.jsp", "plain"})
	entries := make([]webshellZipEntry, webshellMaxEntries+1)
	for i := range entries {
		entries[i].name = fmt.Sprintf("entry-%d.txt", i)
	}
	entries[len(entries)-1] = webshellZipEntry{"past-limit.jsp", "eval("}
	writeWebshellZip(t, countBomb, entries...)
	if err := os.WriteFile(bad, []byte("not a zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	tracker := model.NewSourceTracker()
	src := tracker.Scope(model.DimPersistence, "Webshell 扫描")
	if items := collectWebshell([]string{dir}, 3, src); len(items) != 0 {
		t.Fatalf("skipped entries or malformed archive produced findings: %+v", items)
	}
	states := make(map[string]model.SourceState)
	for _, status := range tracker.List() {
		states[status.Source] = status.Status
	}
	if states[dir] != model.SourceHitLimit || states[sizeBomb] != model.SourceHitLimit ||
		states[countBomb] != model.SourceHitLimit || states[bad] == model.SourceRead || states[bad] == "" {
		t.Errorf("unexpected limits/error statuses: %v", states)
	}
}

func TestWebshellScriptReadLimits(t *testing.T) {
	dir := t.TempDir()
	tracker := model.NewSourceTracker()
	for name, size := range map[string]int{"exact.aspx": webshellMaxEntry, "truncated.aspx": webshellMaxEntry + 1, "skipped.aspx": webshellMaxFileSize + 1} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.Repeat("x", size)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	shared.WithSourceTracker(tracker, func() {
		collectWebshell([]string{dir}, webshellMaxFiles, shared.SourceFor(model.DimPersistence, "Webshell 扫描"))
	})
	got := make(map[string]int)
	for _, source := range tracker.List() {
		if source.Status == model.SourceHitLimit {
			got[filepath.Base(source.Source)] = source.Count
		}
	}
	if n, ok := got["skipped.aspx"]; !ok || n != 0 || got["truncated.aspx"] != 1 || len(got) != 2 {
		t.Fatalf("unexpected script read limit coverage: %v", got)
	}
}
