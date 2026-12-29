package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"guardian/internal/collector"
)

func TestDashboardRendersTimeoutDeclaration(t *testing.T) {
	s := NewServer()
	s.last = collector.ScanResult{
		Host:     collector.HostInfo{Hostname: "srv-01", Platform: "linux"},
		ScanTime: "2026-08-27 00:00:00",
		Timeouts: []collector.TimedOutPart{
			{Dimension: "自启/持久化", Part: "Webshell 扫描", LimitMs: 540000},
		},
	}
	s.hasLast = true

	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	body := rr.Body.String()
	for _, want := range []string{"Webshell 扫描", "数字是不完整的", "不是「没发现」"} {
		if !strings.Contains(body, want) {
			t.Errorf("仪表盘缺少 %q", want)
		}
	}
	if i, j := strings.Index(body, "数字是不完整的"), strings.Index(body, `class="cards"`); i < 0 || j < 0 || i > j {
		t.Errorf("超时声明没有排在统计卡片之前（%d vs %d）", i, j)
	}
	// 与 env/info 同一条约束：页面底部的轮询脚本用 .banner.scan 判断「正在扫描」，
	// 蹭那个类会把一条常驻声明变成永久自动刷新。
	if strings.Contains(body, `class="banner scan"`) {
		t.Error("超时声明用了 .banner.scan，会被轮询脚本误认成扫描进行中")
	}
}

func TestDashboardNoTimeoutNoBanner(t *testing.T) {
	s := NewServer()
	s.last = collector.ScanResult{
		Host: collector.HostInfo{Hostname: "srv-01"}, ScanTime: "2026-08-27 00:00:00",
	}
	s.hasLast = true

	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	if strings.Contains(rr.Body.String(), "数字是不完整的") {
		t.Error("没有任何采集超时，仪表盘却挂上了超时警示")
	}
}
