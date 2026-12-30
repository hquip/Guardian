package report

import (
	"strings"
	"testing"

	"guardian/model"
)

func TestHTMLRendersSourceStatusTable(t *testing.T) {
	res := model.ScanResult{
		Host: model.HostInfo{Hostname: "srv-01"},
		Sources: []model.SourceStatus{
			{Dimension: model.DimAccounts, Part: "账号与登录", Source: "/etc/passwd", Status: model.SourceRead, Count: 12},
			{Dimension: model.DimAccounts, Part: "账号与登录", Source: "/etc/shadow", Status: model.SourceNoPermission, Detail: "需 root 权限"},
			{Dimension: model.DimIntegrity, Part: "包校验", Source: "rpm / dpkg", Status: model.SourceMissingDep, Detail: "无包管理器"},
			{Dimension: model.DimWebLog, Part: "Web 访问日志", Source: "/var/log/nginx/access.log", Status: model.SourceHitLimit, Count: 200000},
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
	data, err := HTML(model.ScanResult{Host: model.HostInfo{Hostname: "srv-01"}})
	if err != nil {
		t.Fatalf("HTML 渲染失败：%v", err)
	}
	if strings.Contains(string(data), "采集源读取明细") {
		t.Error("无来源数据时不应渲染采集源读取明细")
	}
}
