package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/model"
)

func TestRunCorrelateCLI_OutputsAndSanitization(t *testing.T) {
	dir := t.TempDir()

	writeScan := func(name string, r model.ScanResult) string {
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	p1 := writeScan("h1.json", model.ScanResult{
		Host:     model.HostInfo{Hostname: "web-\x1b[31m01", OS: "linux"},
		ScanTime: "2026-12-30 10:00:00",
		Connections: []model.Connection{
			{LocalAddr: "10.0.0.1", LocalPort: 50000, RemoteAddr: "10.0.0.2", RemotePort: 22, Status: "ESTABLISHED", PID: 12, ProcessName: "ssh", RiskLevel: model.RiskHigh},
		},
		Summary: model.Summary{HighCount: 1},
	})
	p2 := writeScan("h2.json", model.ScanResult{
		Host:     model.HostInfo{Hostname: "db-01", OS: "linux"},
		ScanTime: "2026-12-30 10:01:00",
		Connections: []model.Connection{
			{LocalAddr: "10.0.0.2", LocalPort: 22, Status: "LISTEN"},
		},
		EventLogs: []model.EventLogItem{
			{Time: "2026-12-30 09:59:00", Channel: "auth.log", Category: "SSH 成功登录", Detail: "Accepted password for ops from 10.0.0.1 port 50000 ssh2", RiskLevel: model.RiskHigh},
		},
		Summary: model.Summary{HighCount: 1},
	})

	// 1. 终端摘要模式：验证 ANSI 转义序列被 safeField 清洗。
	var out, errBuf bytes.Buffer
	ok := runCorrelateCLI(caseCLIConfig{Inputs: []string{p1, p2}, WindowHours: 24}, &out, &errBuf)
	if !ok {
		t.Fatalf("runCorrelateCLI failed: %s", errBuf.String())
	}
	if strings.Contains(out.String(), "\x1b[31m") {
		t.Errorf("terminal summary leaked raw ANSI escape sequence")
	}
	if !strings.Contains(out.String(), "跨主机横向边") {
		t.Errorf("terminal summary missing lateral edges section: %s", out.String())
	}

	// 2. 同时导出 JSON / HTML / CSV 文件。
	jsonOut := filepath.Join(dir, "case.json")
	htmlOut := filepath.Join(dir, "case.html")
	csvOut := filepath.Join(dir, "case.csv")
	out.Reset()
	errBuf.Reset()
	ok = runCorrelateCLI(caseCLIConfig{
		Inputs:      []string{p1, p2},
		WindowHours: 24,
		JSONOut:     jsonOut,
		HTMLOut:     htmlOut,
		CSVOut:      csvOut,
	}, &out, &errBuf)
	if !ok {
		t.Fatalf("runCorrelateCLI file export failed: %s", errBuf.String())
	}
	for _, f := range []string{jsonOut, htmlOut, csvOut} {
		info, err := os.Stat(f)
		if err != nil || info.Size() == 0 {
			t.Errorf("expected non-empty output file %s, err=%v", f, err)
		}
	}

	// 3. 无有效输入时应返回 false 并在 stderr 报错。
	out.Reset()
	errBuf.Reset()
	if runCorrelateCLI(caseCLIConfig{Inputs: []string{filepath.Join(dir, "does-not-exist.json")}}, &out, &errBuf) {
		t.Errorf("expected failure when no valid scans loaded")
	}
	if !strings.Contains(errBuf.String(), "未加载到任何有效") {
		t.Errorf("expected clear stderr error, got: %s", errBuf.String())
	}

	// 4. 输出路径与输入扫描证据文件冲突时应拒绝覆盖原始文件。
	origData, err := os.ReadFile(p1)
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if runCorrelateCLI(caseCLIConfig{Inputs: []string{dir}, JSONOut: p1}, &out, &errBuf) {
		t.Errorf("expected failure when output path collides with imported scan file")
	}
	if !strings.Contains(errBuf.String(), "拒绝覆盖原始证据") {
		t.Errorf("expected overwrite-protection error on stderr, got: %s", errBuf.String())
	}
	afterData, err := os.ReadFile(p1)
	if err != nil || !bytes.Equal(origData, afterData) {
		t.Errorf("original scan file was modified despite collision check")
	}
}
