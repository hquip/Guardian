package web

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"guardian/model"
	"guardian/scan"
)

func TestRulesUploadDispatch(t *testing.T) {
	s := NewServer()
	options := make(chan scan.ScanOptions, 1)
	s.scanAll = func(opt scan.ScanOptions) model.ScanResult {
		options <- opt
		return model.ScanResult{}
	}
	var body bytes.Buffer
	m := multipart.NewWriter(&body)
	part, err := m.CreateFormFile("file", "standard.yar")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(part, "rule good { strings: $a = \"marker\" condition: $a }\nrule skipped { condition: pe.is_pe }"); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/rules", &body)
	req.Header.Set("Content-Type", m.FormDataContentType())
	resp := httptest.NewRecorder()
	s.Handler().ServeHTTP(resp, req)
	if resp.Code != http.StatusSeeOther {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	select {
	case opt := <-options:
		got := opt.ImportedRules
		if got == nil || len(got.YARA) != 1 || got.YARA[0].Name != "good" || len(got.YARAIssues) != 1 || got.YARAIssues[0].Rule != "skipped" {
			t.Fatalf("incorrect scan options: %+v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upload did not start a scan")
	}
}
