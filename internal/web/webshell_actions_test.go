package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"guardian/internal/collector"
)

func TestJcmdDumpHandler(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("JAVA_HOME", "")
	t.Setenv("PATH", dir)
	s := NewServer()
	s.hasLast = true
	s.last.MemShell = []collector.MemShellItem{{PID: 42, Name: "java"}, {PID: 43, Name: "php-fpm"}}
	handler := s.Handler()
	request := func(method, pid, site string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/action/jcmd-dump", strings.NewReader("pid="+pid))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if site != "" {
			r.Header.Set("Sec-Fetch-Site", site)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	for _, tt := range []struct {
		method, pid, site string
		want              int
	}{
		{http.MethodGet, "42", "", 405},
		{http.MethodPost, "0", "", 400},
		{http.MethodPost, "2147483648", "", 400},
		{http.MethodPost, "42", "cross-site", 403},
		{http.MethodPost, "43", "", 404},
		{http.MethodPost, "44", "", 404},
		{http.MethodPost, "42", "", 503},
	} {
		if w := request(tt.method, tt.pid, tt.site); w.Code != tt.want {
			t.Errorf("%s PID %s site %s: got %d, want %d: %s", tt.method, tt.pid, tt.site, w.Code, tt.want, w.Body)
		}
	}
	if runtime.GOOS != "windows" {
		if err := os.WriteFile(filepath.Join(dir, "jcmd"), []byte("#!/bin/sh\nprintf '%s %s\\n' \"$1\" \"$2\"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		w := request(http.MethodPost, "42", "same-origin")
		if w.Code != 200 || w.Header().Get("Content-Disposition") != `attachment; filename="jcmd-42.txt"` ||
			w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), "42 Thread.print") {
			t.Errorf("unexpected download status/headers/body: %d %v %s", w.Code, w.Header(), w.Body)
		}
	}
}

func TestDashboardRendersWebshellActions(t *testing.T) {
	s := NewServer()
	s.hasLast = true
	webshell := filepath.Join(t.TempDir(), "app.war")
	s.last.Persistence = []collector.PersistenceItem{{Category: "Webshell", Command: webshell, Name: "app.war"}}
	s.last.MemShell = []collector.MemShellItem{{PID: 42, Name: "java"}, {PID: 43, Name: "php-fpm"}}
	if !quarantineCandidates(&s.last)[normQuarantinePath(webshell)] || s.checkQuarantinePath(webshell) != nil {
		t.Fatal("Webshell archive is not an allowed quarantine path")
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	body := w.Body.String()
	for _, want := range []string{`name="path" value="` + webshell + `"`, "隔离文件", `action="/action/jcmd-dump"`, "jcmd 现场采集", `name="pid" value="42"`} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard missing %q", want)
		}
	}
	if strings.Count(body, `action="/action/jcmd-dump"`) != 1 || strings.Contains(body, `name="pid" value="43"`) {
		t.Error("jcmd action must only appear for the JVM")
	}
	defaultNote := strings.Index(body, "默认不检查字节码篡改")
	warning := strings.Index(body, "警告：重转换可能撤销一次性 ClassFileTransformer 的修改，改变服务行为并破坏现场证据。")
	optIn := strings.Index(body, "-jvm-retransform")
	empty := strings.Index(body, "空结果不能排除字节码篡改")
	if !(defaultNote >= 0 && defaultNote < warning && warning < optIn && optIn < empty) {
		t.Error("dashboard should describe default coverage and warn before explaining retransformation opt-in")
	}
}
