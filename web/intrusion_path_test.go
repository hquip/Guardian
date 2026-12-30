package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"guardian/model"
)

func TestPathEndpointAndDashboard(t *testing.T) {
	s := NewServer()
	handler := s.Handler()
	request := func(url string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, url, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d", url, rec.Code)
		}
		return rec
	}
	if got := strings.TrimSpace(request("/api/path.json").Body.String()); got != "null" {
		t.Fatalf("no scan must not look like a clean scan, got %q", got)
	}
	s.hasLast = true
	s.last.IntrusionPath = &model.IntrusionPathGraph{
		Nodes:   []model.PathNode{{ID: "N1", Stage: model.PathEntry, Label: "request <example>"}},
		Gaps:    []model.PathGap{{Stage: model.PathExecution, MissingSources: []string{"denied.log"}}},
		Summary: "测试路径",
	}
	response := request("/api/path.json")
	var graph model.IntrusionPathGraph
	if err := json.Unmarshal(response.Body.Bytes(), &graph); err != nil ||
		len(graph.Nodes) != 1 || len(graph.Gaps) != 1 || graph.Summary != "测试路径" ||
		response.Header().Get("Content-Type") != "application/json" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected path endpoint: %s (%v)", response.Body.String(), err)
	}
	body := request("/?tab=path").Body.String()
	for _, want := range []string{`data-tab="path"`, `id="path"`, "入侵路径还原", "未纳入路径的线索", "request &lt;example&gt;", "denied.log"} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard is missing %q", want)
		}
	}
	if strings.Contains(body, `aria-label="单机入侵路径图"`) {
		t.Error("an unlinked finding should not appear in the path diagram")
	}
}
