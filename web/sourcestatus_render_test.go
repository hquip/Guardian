package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"guardian/model"
)

func TestDashboardRendersSourceStatusTable(t *testing.T) {
	s := NewServer()
	s.last = model.ScanResult{
		Host:     model.HostInfo{Hostname: "srv-01", Platform: "linux"},
		ScanTime: "2026-12-29 16:00:00",
		Sources: []model.SourceStatus{
			{Dimension: model.DimAccounts, Part: "账号与登录", Source: "/etc/shadow", Status: model.SourceNoPermission, Detail: "需 root"},
			{Dimension: model.DimWebLog, Part: "Web 访问日志", Source: "常见 Web 访问日志", Status: model.SourceNotFound},
		},
	}
	s.hasLast = true

	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	body := rr.Body.String()
	for _, want := range []string{
		"采集源读取明细（2 个来源）",
		"/etc/shadow",
		"无权限",
		"未发现",
		"1 个采集源未完整读取",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("仪表盘缺少 %q", want)
		}
	}
}
