package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"guardian/internal/collector"
)

// 与 report 侧同理：模板对 .Res.Runtime 的引用只在渲染那一刻才被校验，
// 而一条不显示的环境声明不像故障——没人会发现它没了。所以真渲染一次。

func TestDashboardRendersRuntimeEnvIsolated(t *testing.T) {
	s := NewServer()
	s.last = collector.ScanResult{
		Host:     collector.HostInfo{Hostname: "pod-abc", Platform: "linux"},
		ScanTime: "2026-08-27 00:00:00",
		Runtime: collector.RuntimeEnv{
			Kind: "容器内", Platform: "Docker", Isolated: true,
			Evidence: []string{"存在 /.dockerenv"},
			Scope:    []string{"本次结果描述的是这个 Docker 内部的视野，不是宿主机。"},
		},
	}
	s.hasLast = true

	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	body := rr.Body.String()
	for _, want := range []string{"容器内（Docker）", "适用范围受此限制", "不是宿主机"} {
		if !strings.Contains(body, want) {
			t.Errorf("仪表盘缺少 %q", want)
		}
	}
	// 声明要排在统计卡片之前，理由同 report 侧。
	if i, j := strings.Index(body, "适用范围受此限制"), strings.Index(body, `class="cards"`); i < 0 || j < 0 || i > j {
		t.Errorf("环境声明没有排在统计卡片之前（%d vs %d）", i, j)
	}
	// 不能蹭 .banner.scan：页面底部的轮询脚本用它判断「是否正在扫描」，
	// 一条常驻声明挂上那个类，会把页面变成永久自动刷新。
	if strings.Contains(body, `class="banner scan"`) {
		t.Error("环境声明用了 .banner.scan，会被轮询脚本误认成扫描进行中")
	}
}

func TestDashboardRendersRuntimeEnvBlindspots(t *testing.T) {
	s := NewServer()
	s.last = collector.ScanResult{
		Host:     collector.HostInfo{Hostname: "win-box", Platform: "windows"},
		ScanTime: "2026-08-27 00:00:00",
		Runtime: collector.RuntimeEnv{
			Kind:       "物理机",
			Scope:      []string{"未发现容器、WSL 等隔离环境的迹象"},
			Blindspots: []string{"本机注册了 1 个 WSL 发行版：Ubuntu-22.04（WSL2）"},
		},
	}
	s.hasLast = true

	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	body := rr.Body.String()
	if !strings.Contains(body, "Ubuntu-22.04") {
		t.Error("WSL 盲区声明没有渲染出来")
	}
	if strings.Contains(body, "适用范围受此限制") {
		t.Error("物理机上出现了「视野受限」的警示——每台正常机器都顶着黄条，真正受限的那次就没人当回事了")
	}
}

func TestDashboardRendersMissingRuntimeEnv(t *testing.T) {
	s := NewServer()
	s.last = collector.ScanResult{Host: collector.HostInfo{Hostname: "old"}, ScanTime: "2026-08-27 00:00:00"}
	s.hasLast = true

	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	if !strings.Contains(rr.Body.String(), "未附运行环境声明") {
		t.Error("缺少 Runtime 字段时页面上一个字都没提——空白会被读成「没什么好说的」")
	}
}
