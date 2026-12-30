package collector

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"guardian/collector/cloud"
)

func cloudTestAWSEnv(t *testing.T) {
	t.Helper()
	t.Setenv("AWS_ACCESS_KEY_ID", "fixture-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "fixture-secret")
	t.Setenv("AWS_SESSION_TOKEN", "fixture-token")
	t.Setenv("AWS_REGION", "us-east-1")
}

func TestCloudLiveDefaultsOff(t *testing.T) {
	cloudTestAWSEnv(t)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(500) }))
	defer server.Close()
	t.Setenv("AWS_ENDPOINT_URL", server.URL)
	r := ScanAll()
	if calls.Load() != 0 {
		t.Fatalf("ScanAll called cloud endpoint %d times", calls.Load())
	}
	for _, s := range r.Sources {
		if s.Part == cloud.PartLive {
			t.Fatalf("unexpected live collector source: %+v", s)
		}
	}
}
