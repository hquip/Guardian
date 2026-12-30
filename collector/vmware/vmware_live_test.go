package vmware

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"guardian/collector/shared"
	"guardian/model"
)

func TestCollectLive(t *testing.T) {
	for _, tc := range []struct {
		name                                           string
		enabled, compromised, legacy, denied, insecure bool
		want                                           int
	}{
		{name: "off by default", insecure: true},
		{name: "TLS is verified by default", enabled: true},
		{name: "clean", enabled: true, insecure: true},
		{name: "compromised and legacy session", enabled: true, insecure: true, compromised: true, legacy: true, want: 5},
		{name: "authentication denied", enabled: true, insecure: true, denied: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var calls []string
			sessionPath := sessionAPI
			prefix := "/api"
			if tc.legacy {
				sessionPath = legacySessionAPI
				prefix = "/rest"
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				calls = append(calls, r.Method+" "+r.URL.Path)
				mu.Unlock()
				if tc.legacy && r.Method == http.MethodPost && r.URL.Path == sessionAPI {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				if r.Method == http.MethodPost && r.URL.Path == sessionPath {
					user, pass, _ := r.BasicAuth()
					if user != "test-user" || pass != "fixture-password" {
						t.Error("incorrect basic auth")
					}
					if tc.denied {
						w.WriteHeader(http.StatusUnauthorized)
					} else if tc.legacy {
						fmt.Fprint(w, `{"value":"fixture-session"}`)
					} else {
						fmt.Fprint(w, `"fixture-session"`)
					}
					return
				}
				if r.Header.Get("vmware-api-session-id") != "fixture-session" || r.Header.Get("Authorization") != "" {
					t.Error("incorrect session authentication")
				}
				if r.Method == http.MethodDelete && r.URL.Path == sessionPath {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				if r.Method != http.MethodGet {
					t.Errorf("unexpected method: %s", r.Method)
				}
				if tc.legacy && strings.HasPrefix(r.URL.Path, "/api/") {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				clean, unclean := "", ""
				switch r.URL.Path {
				case prefix + "/vcenter/host":
					clean, unclean = `[{"host":"host-1","name":"esxi","connection_state":"CONNECTED"}]`, `[{"host":"host-1","connection_state":"DISCONNECTED"},{"name":"other","connection_state":"NOT_RESPONDING"}]`
				case prefix + "/vcenter/vm":
					clean, unclean = `[]`, `[{"name":"guest.lockbit"}]`
				case prefix + "/appliance/access/ssh":
					clean, unclean = "false", "true"
				case prefix + "/appliance/access/shell":
					clean, unclean = `{"enabled":false,"timeout":0}`, `{"enabled":true,"timeout":3600}`
				default:
					t.Errorf("unexpected request: %s", r.URL.Path)
				}
				if tc.compromised {
					clean = unclean
				}
				if tc.legacy {
					fmt.Fprintf(w, `{"value":%s}`, clean)
					return
				}
				fmt.Fprint(w, clean)
			}))
			defer server.Close()
			tracker := model.NewSourceTracker()
			defer shared.BindSourceTracker(tracker)()
			t.Setenv("GOVC_URL", server.URL)
			t.Setenv("GOVC_USERNAME", "test-user")
			t.Setenv("GOVC_PASSWORD", "fixture-password")
			got := CollectLive(LiveOptions{Enabled: tc.enabled, Insecure: tc.insecure})
			if len(got) != tc.want {
				t.Errorf("unexpected findings: %+v", got)
			}
			mu.Lock()
			observed := slices.Clone(calls)
			mu.Unlock()
			switch {
			case !tc.enabled:
				if len(tracker.List()) != 0 || len(observed) != 0 {
					t.Fatal("live checks ran without opt-in")
				}
			case !tc.insecure:
				expectSources(t, tracker, PartLive, map[string]model.SourceState{sessionAPI: model.SourceUnavailable})
			case tc.denied:
				expectSources(t, tracker, PartLive, map[string]model.SourceState{sessionAPI: model.SourceNoPermission})
				if !reflect.DeepEqual(observed, []string{"POST " + sessionAPI}) {
					t.Fatalf("queried endpoints after auth failure: %v", observed)
				}
			default:
				want := []string{"POST " + sessionPath, "GET " + prefix + "/vcenter/host", "GET " + prefix + "/vcenter/vm",
					"GET " + prefix + "/appliance/access/ssh", "GET " + prefix + "/appliance/access/shell", "DELETE " + sessionPath}
				if tc.legacy {
					legacyWant := []string{"POST " + sessionAPI}
					for _, request := range want {
						if strings.HasPrefix(request, "GET /rest/") {
							legacyWant = append(legacyWant, strings.Replace(request, "/rest/", "/api/", 1))
						}
						legacyWant = append(legacyWant, request)
					}
					want = legacyWant
				}
				if !reflect.DeepEqual(observed, want) {
					t.Errorf("requests = %v, want %v", observed, want)
				}
				expectSources(t, tracker, PartLive, map[string]model.SourceState{
					sessionPath: model.SourceRead, "DELETE " + sessionPath: model.SourceRead,
					prefix + "/vcenter/host": model.SourceRead, prefix + "/vcenter/vm": model.SourceRead,
					prefix + "/appliance/access/ssh": model.SourceRead, prefix + "/appliance/access/shell": model.SourceRead,
				})
			}
		})
	}
}

func TestLiveMissingSessionEndpoints(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("unexpected method %s", r.Method)
		}
		switch r.URL.Path {
		case sessionAPI:
			w.WriteHeader(http.StatusNotFound)
		case legacySessionAPI:
			w.WriteHeader(http.StatusMethodNotAllowed)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer server.Close()
	tracker := model.NewSourceTracker()
	defer shared.BindSourceTracker(tracker)()
	opt := LiveOptions{Enabled: true, Insecure: true, URL: server.URL, User: "test-user", Pass: "fixture-password"}
	if got := CollectLive(opt); len(got) != 0 {
		t.Fatalf("unexpected findings without a session: %+v", got)
	}
	expectSources(t, tracker, PartLive, map[string]model.SourceState{
		sessionAPI: model.SourceNotFound, legacySessionAPI: model.SourceUnavailable,
	})
}

func TestLiveMalformedPayload(t *testing.T) {
	tracker := model.NewSourceTracker()
	c := liveClient{scope: tracker.Scope(model.DimLogAudit, PartLive)}
	var enabled bool
	for _, bad := range []string{"null", `{"value":null}`, `{"enabled":true}`, "malformed"} {
		if c.decoded("/api/appliance/access/ssh", http.StatusOK, []byte(bad), &enabled) {
			t.Errorf("accepted malformed response %q", bad)
		}
	}
	expectSources(t, tracker, PartLive, map[string]model.SourceState{"/api/appliance/access/ssh": model.SourceUnavailable})
}
