package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"guardian/model"
)

func TestSOCOverview(t *testing.T) {
	for _, tc := range []struct {
		name string
		res  model.ScanResult
		want []string
	}{
		{
			name: "findings and partial coverage",
			res: model.ScanResult{
				Processes:   []model.ProcessInfo{{Name: "suspicious-process", RiskLevel: model.RiskMedium}},
				Persistence: []model.PersistenceItem{{Name: "high-priority-item", RiskLevel: model.RiskHigh}},
				Coverage:    []model.CoverageItem{{Dimension: model.DimWebLog, Status: model.CoverageDone, SourceIssues: 1}},
				Sources:     []model.SourceStatus{{Dimension: model.DimWebLog, Source: "unread.log", Status: model.SourceNoPermission}},
			},
			want: []string{"高危与可疑发现", "1 个采集源未完整读取", "未完整读取 · 无权限", "来源未完整读取", `data-finding-tab="persistence"`},
		},
		{
			name: "empty complete result",
			res:  model.ScanResult{Coverage: []model.CoverageItem{{Dimension: model.DimWebLog, Status: model.CoverageDone}}},
			want: []string{"本次扫描未报告高危 / 可疑发现"},
		},
		{
			name: "empty incomplete result",
			res: model.ScanResult{
				Coverage:    []model.CoverageItem{{Dimension: model.DimWebLog, Status: model.CoverageSkipped}},
				Timeouts:    []model.TimedOutPart{{Dimension: model.DimProcess, Part: "进程采集"}},
				Unsupported: []model.UnsupportedPart{{Dimension: model.DimLogAudit, Part: "日志采集"}},
			},
			want: []string{"1 个维度未完整采集", "1 个片段超时或中断", "1 个片段不支持", "不能据此排除异常"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewServer()
			s.last, s.hasLast = tc.res, true
			rr := httptest.NewRecorder()
			s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
			if rr.Code != http.StatusOK {
				t.Fatalf("status = %d", rr.Code)
			}
			body := rr.Body.String()
			for _, want := range append(tc.want, `<details class="card ioc">`, `id="theme-toggle"`, `data-tab="path"`) {
				if !strings.Contains(body, want) {
					t.Errorf("dashboard missing %q", want)
				}
			}
			if low := strings.Index(body, "suspicious-process"); low >= 0 && strings.Index(body, "high-priority-item") >= low {
				t.Error("high-risk finding was not displayed first")
			}
		})
	}
}

func TestSOCWindowsEventEvidenceQueryMatchesRow(t *testing.T) {
	s := NewServer()
	s.last = model.ScanResult{
		Host: model.HostInfo{Platform: "windows"},
		EventLogs: []model.EventLogItem{
			{Channel: "Security", EventID: 4625, Category: "登录失败", RiskLevel: model.RiskMedium},
			{Channel: "USBSTOR", Category: "USB 接入", RiskLevel: model.RiskMedium},
		},
	}
	s.hasLast = true
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	body := rr.Body.String()
	for _, tc := range []struct{ query, cells string }{
		{"4625 登录失败", "<td>4625</td> <td>登录失败</td>"},
		{"USB 接入", "<td>-</td> <td>USB 接入</td>"},
	} {
		if !strings.Contains(body, `data-finding-tab="eventlog" data-finding-label="`+tc.query+`"`) ||
			!strings.Contains(body, tc.cells) {
			t.Errorf("evidence query %q does not match the rendered event cells", tc.query)
		}
	}
}

func TestSOCCoverageKeepsWSLBlindspotVisible(t *testing.T) {
	s := NewServer()
	const blindspot = "本机注册了 1 个 WSL 发行版：Ubuntu-22.04（WSL2）"
	s.last = model.ScanResult{
		Host: model.HostInfo{Platform: "windows"},
		Runtime: model.RuntimeEnv{
			Kind:       "物理机",
			Blindspots: []string{blindspot},
		},
	}
	s.hasLast = true
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/?tab=coverage", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	_, main, ok := strings.Cut(rr.Body.String(), "<main>")
	if !ok {
		t.Fatal("dashboard is missing its main content")
	}
	shared, _, ok := strings.Cut(main, "<section ")
	if !ok || !strings.Contains(shared, blindspot) {
		t.Error("WSL blindspot is not in the shared notice above the dashboard tabs")
	}
}
