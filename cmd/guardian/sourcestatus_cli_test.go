package main

import (
	"bytes"
	"strings"
	"testing"

	"guardian/internal/collector"
)

func TestPrintSourceStatusShowsIncompleteAndSanitizes(t *testing.T) {
	var buf bytes.Buffer
	r := collector.ScanResult{
		Sources: []collector.SourceStatus{
			{Dimension: collector.DimAccounts, Source: "/etc/passwd", Status: collector.SourceRead, Count: 20},
			{Dimension: collector.DimAccounts, Source: "/etc/shadow\x1b[31m", Status: collector.SourceNoPermission, Detail: "permission denied\nfake"},
			{Dimension: collector.DimIntegrity, Source: "rpm/dpkg", Status: collector.SourceMissingDep, Detail: "未安装"},
			{Dimension: collector.DimCmdHistory, Source: "/root/.bash_history", Status: collector.SourceHitLimit, Count: 2000},
		},
	}
	printSourceStatus(&buf, r)
	out := buf.String()

	for _, want := range []string{"采集源受限 3/4", "无权限", "依赖缺失", "触发上限", "/etc/shadow", "rpm/dpkg"} {
		if !strings.Contains(out, want) {
			t.Errorf("printSourceStatus 缺少 %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "/etc/passwd") {
		t.Errorf("已读来源不应出现在受限列表中:\n%s", out)
	}
	if strings.Contains(out, "\x1b[31m") {
		t.Errorf("未清洗 ANSI 控制序列:\n%s", out)
	}
}

func TestPrintSourceStatusSilentWhenAllComplete(t *testing.T) {
	var buf bytes.Buffer
	r := collector.ScanResult{
		Sources: []collector.SourceStatus{
			{Dimension: collector.DimAccounts, Source: "/etc/passwd", Status: collector.SourceRead, Count: 10},
			{Dimension: collector.DimWebLog, Source: "常见 Web 访问日志", Status: collector.SourceNotFound},
		},
	}
	printSourceStatus(&buf, r)
	if buf.Len() != 0 {
		t.Errorf("无受限来源时不应输出，实际：%s", buf.String())
	}
}
