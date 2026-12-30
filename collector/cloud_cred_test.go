package collector

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCloudOverlayKubeconfigCredentials(t *testing.T) {
	for _, tt := range []struct {
		name, config string
		want         []string
	}{
		{"empty YAML value with comment", "users:\n- user:\n    token: # unset\n    password: '${PASSWORD}' # placeholder\n", []string{}},
		{"quoted YAML credential with inline comment", "users:\n- user:\n    'token': 'synthetic#token' # comment\n", []string{"token"}},
		{"JSON credential keys", `{"users":[{"user":{"token":"synthetic-token","client-key-data":"synthetic-inline-data","password":"synthetic-password"}}]}`, []string{"client-key-data", "password", "token"}},
		{"JSON placeholders", `{"users":[{"user":{"token":"${TOKEN}","client-key-data":null,"password":""}}]}`, []string{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseCloudOverlayFile("root/.kube/config", []byte(tt.config)); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("credential keys = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCloudCredentialFiles(t *testing.T) {
	home := t.TempDir()
	rels := []string{".tccli/default.credential", ".tccli/work.credential", ".huaweicloud/credentials",
		".huaweicloud/config.json", ".hcloud/config.json", ".azure/msal_token_cache.json",
		".azure/msal_token_cache.bin", ".azure/azureProfile.json", ".azure/service_principal_entries.json"}
	for _, rel := range rels {
		p := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("SyntheticCredentialNeverReported"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	st := NewSourceTracker()
	WithSourceTracker(st, func() {
		if got := collectCloudCredentialFiles([]string{home, t.TempDir()}, false); len(got) != len(rels) {
			t.Fatalf("credential findings = %d, want %d", len(got), len(rels))
		} else if data, _ := json.Marshal(got); strings.Contains(string(data), "SyntheticCredentialNeverReported") {
			t.Fatal("credential file content leaked")
		}
	})
	statuses := map[SourceState]int{}
	for _, s := range st.List() {
		statuses[s.Status]++
	}
	if statuses[SourceRead] != len(rels)+1 || statuses[SourceNotFound] != len(rels) {
		t.Fatalf("unexpected status totals: %v", statuses)
	}
}

func TestCloudEnvParsers(t *testing.T) {
	want := []string{"AWS_SECRET_ACCESS_KEY", "CUSTOM_ACCESS_ID", "GOOGLE_APPLICATION_CREDENTIALS"}
	raw := []byte("AWS_SECRET_ACCESS_KEY=SyntheticSecret8z=\x00CUSTOM_ACCESS_ID=AKIA0123456789ABCDXY\x00GOOGLE_APPLICATION_CREDENTIALS=/path/to/account.json\x00AZURE_CLIENT_SECRET=your-client-secret\x00AWS_SESSION_TOKEN=\x00AWS_SECRET_ACCESS_KEY=SyntheticSecret8z=\x00unrelated=normal\x00")
	if got := parseCloudProcEnv(raw); !reflect.DeepEqual(got, want) {
		t.Fatalf("wrong process variable names: %v", got)
	}
	if got := parseCloudProcEnv(nil); len(got) != 0 {
		t.Fatal("empty process environment generated a finding")
	}

	for _, test := range []struct{ runtime, raw string }{
		{"docker", `[{"Name":"/worker","Config":{"Env":["TENCENTCLOUD_SECRET_ID=SyntheticSecret8z=","AWS_SESSION_TOKEN=your-token","VERSION=normal"]}}]`},
		{"crictl", `{"status":{"metadata":{"name":"worker"}},"info":{"runtimeSpec":{"process":{"env":["TENCENTCLOUD_SECRET_ID=SyntheticSecret8z="]}}}}`},
	} {
		t.Run(test.runtime, func(t *testing.T) {
			name, got, err := parseCloudContainerEnv(test.runtime, []byte(test.raw))
			if err != nil || name != "worker" || !reflect.DeepEqual(got, []string{"TENCENTCLOUD_SECRET_ID"}) {
				t.Fatal("unexpected container environment parsing result")
			}
			if _, _, err := parseCloudContainerEnv(test.runtime, []byte(`{"info":`)); err == nil {
				t.Fatal("malformed input accepted")
			}
		})
	}
}

func TestCloudIMDS(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("X-aws-ec2-metadata-token") != "" {
			t.Error("unexpected probe method or token header")
		}
		switch r.URL.Path {
		case "/open":
			w.Write([]byte("SyntheticMetadataNeverReported"))
		case "/unauthorized":
			w.WriteHeader(http.StatusUnauthorized)
		case "/forbidden":
			w.WriteHeader(http.StatusForbidden)
		case "/slow":
			<-r.Context().Done()
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()

	st := NewSourceTracker()
	WithSourceTracker(st, func() {
		client := server.Client()
		client.Timeout = 500 * time.Millisecond
		items := probeCloudIMDS(client, []string{server.URL + "/open", server.URL + "/unauthorized", server.URL + "/forbidden", server.URL + "/unknown", closed.URL, server.URL + "/slow"})
		if len(items) != 1 || items[0].Location != server.URL+"/open" {
			t.Fatalf("unexpected IMDS findings: %v", items)
		}
		if data, _ := json.Marshal(items); strings.Contains(string(data), "SyntheticMetadataNeverReported") {
			t.Fatal("metadata body leaked")
		}
	})
	for _, s := range st.List() {
		want := SourceRead
		switch s.Source {
		case closed.URL:
			want = SourceMissingDep
		case server.URL + "/slow":
			want = SourceHitLimit
		}
		if s.Part != partCloudIMDS || s.Status != want {
			t.Fatalf("unexpected source status: %+v", s)
		}
	}
	if len(st.List()) != 6 {
		t.Fatalf("unexpected status count: %d", len(st.List()))
	}
}

func TestCloudIMDSOffByDefault(t *testing.T) {
	st := NewSourceTracker()
	WithSourceTracker(st, func() {
		if items := collectCloudIMDS(); len(items) != 0 {
			t.Fatalf("unexpected findings: %v", items)
		}
	})
	if got := st.List(); len(got) != 0 {
		t.Fatalf("IMDS endpoints probed without opt-in: %+v", got)
	}
}

func TestOptInCoverageNotes(t *testing.T) {
	note := func(goos string, opt ScanOptions) string {
		for _, c := range buildCoverageFor(goos, opt, &ScanResult{}) {
			if c.Dimension == dimPersist {
				return c.Note
			}
		}
		t.Fatal("persistence coverage missing")
		return ""
	}
	if got := note("linux", ScanOptions{}); !strings.Contains(got, "-cloud-imds") || !strings.Contains(got, "-k8s-api") {
		t.Fatalf("linux note=%q", got)
	}
	if got := note("windows", ScanOptions{}); !strings.Contains(got, "-cloud-imds") || strings.Contains(got, "-k8s-api") {
		t.Fatalf("windows note=%q", got)
	}
	if got := note("linux", ScanOptions{SkipPersistence: true}); strings.Contains(got, "默认关闭") {
		t.Fatalf("skipped note=%q", got)
	}
	SetCloudIMDS(true)
	SetK8sAPI(true)
	defer SetCloudIMDS(false)
	defer SetK8sAPI(false)
	if got := note("linux", ScanOptions{}); strings.Contains(got, "默认关闭") {
		t.Fatalf("enabled note=%q", got)
	}
	if got := strings.Join(enabledOptInProbes("linux"), " "); got != "-cloud-imds -k8s-api" {
		t.Fatalf("enabled Linux probes = %q", got)
	}
	if got := strings.Join(enabledOptInProbes("windows"), " "); got != "-cloud-imds" {
		t.Fatalf("enabled Windows probes = %q", got)
	}
}
