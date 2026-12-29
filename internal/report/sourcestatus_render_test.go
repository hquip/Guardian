package report

import (
	"strings"
	"testing"

	"guardian/internal/collector"
)

func TestHTMLRendersSourceStatusTable(t *testing.T) {
	res := collector.ScanResult{
		Host: collector.HostInfo{Hostname: "srv-01"},
		Sources: []collector.SourceStatus{
			{Dimension: collector.DimAccounts, Part: "账号与登录", Source: "/etc/passwd", Status: collector.SourceRead, Count: 12},
			{Dimension: collector.DimAccounts, Part: "账号与登录", Source: "/etc/shadow", Status: collector.SourceNoPermission, Detail: "需 root 权限"},
			{Dimension: collector.DimIntegrity, Part: "包校验", Source: "rpm / dpkg", Status: collector.SourceMissingDep, Detail: "无包管理器"},
			{Dimension: collector.DimWebLog, Part: "Web 访问日志", Source: "/var/log/nginx/access.log", Status: collector.SourceHitLimit, Count: 200000},
		},
	}
	data, err := HTML(res)
	if err != nil {
		t.Fatalf("HTML 渲染失败：%v", err)
	}
	body := string(data)
	for _, want := range []string{
		"采集源读取明细（4 个来源）",
		"/etc/shadow",
		"无权限",
		"依赖缺失",
		"触发上限",
		"3 个采集源未完整读取",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("HTML 报告缺少 %q", want)
		}
	}
}

func TestHTMLOmitsSourceStatusTableWhenEmpty(t *testing.T) {
	data, err := HTML(collector.ScanResult{Host: collector.HostInfo{Hostname: "srv-01"}})
	if err != nil {
		t.Fatalf("HTML 渲染失败：%v", err)
	}
	if strings.Contains(string(data), "采集源读取明细") {
		t.Error("无来源数据时不应渲染采集源读取明细")
	}
}
