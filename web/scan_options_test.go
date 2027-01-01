package web

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"guardian/model"
	"guardian/scan"
)

func TestWebScansApplyConfiguredOptions(t *testing.T) {
	for _, tc := range []struct {
		name, method, path string
		cached             bool
		days               int
	}{
		{"initial dashboard", http.MethodGet, "/", false, 0},
		{"rescan", http.MethodPost, "/scan?ajax=1&days=42", true, 42},
		{"initial report", http.MethodGet, "/report?format=json", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewServer()
			options := scan.ScanOptions{
				SkipProcess: true, SkipWebLog: true, CloudAuditPath: "audit.json", PerimeterLogPath: "vpn.log", LogDirs: []string{"/data/logs"},
				OTGuard: true, OTDirs: []string{"projects", "logs"}, OTBaselinePath: "ot-baseline.json",
			}
			s.SetScanOptions(options)
			s.hasLast = tc.cached
			calls := make(chan scan.ScanOptions, 1)
			s.scanAll = func(opt scan.ScanOptions) model.ScanResult {
				calls <- opt
				return model.ScanResult{}
			}
			rr := httptest.NewRecorder()
			s.Handler().ServeHTTP(rr, httptest.NewRequest(tc.method, tc.path, nil))
			if rr.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rr.Code)
			}
			options.TimelineDays = tc.days
			select {
			case got := <-calls:
				if !reflect.DeepEqual(got, options) {
					t.Errorf("scan options = %+v, want %+v", got, options)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("request did not invoke the scanner")
			}
		})
	}
}
