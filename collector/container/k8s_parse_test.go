package container

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestKubeStaticManifest(t *testing.T) {
	data := `# example k8s manifest
---
apiVersion: v1
kind: Pod
metadata: {name: 'privileged # pod', namespace: kube-system}
spec:
  hostPID: TRUE
  hostNetwork: true
  containers:
  - name: sample
    image: example.test/tools/xmrig:tag
    securityContext: {privileged: true}
    command: [
      'sh', '-c',
      'echo ok'
    ]
    args:
    - >-
      curl https://example.test/example |
      sh
  volumes:
    - name: host
      hostPath: { path: "/etc" }
---
{"kind":"Pod","metadata":{"name":"safe"},"spec":{"containers":[{"name":"app","image":"nginx:latest"}]}}
`
	objects, err := parseKubeManifest([]byte(data))
	if err != nil || len(objects) != 2 {
		t.Fatalf("objects=%+v err=%v", objects, err)
	}
	unsafe, err := objects[0].podSpec()
	if r := unsafe.risk(); err != nil || r.Score != 230 || objects[0].Metadata.name() != "kube-system/privileged # pod" {
		t.Fatalf("pod=%+v risk=%+v err=%v", unsafe, r, err)
	}
	safe, err := objects[1].podSpec()
	if err != nil || safe.risk().Score != 0 {
		t.Fatalf("safe=%+v err=%v", safe, err)
	}
	for _, clean := range []string{"", "# comment\n---\n...\n"} {
		if items, err := parseKubeManifest([]byte(clean)); len(items) != 0 || err != nil {
			t.Fatalf("empty: %v %v", items, err)
		}
	}
	for _, bad := range []string{
		"kind: Pod\nspec:\n  hostPID: true\n  hostPID: false\n",
		"kind: Pod\nspec: { hostPID: true\n",
		"kind: Pod\nspec:\n\thostPID: true\n",
		"kind: Pod\nspec:\n  containers: *unsupported\n",
	} {
		if _, err := parseKubeManifest([]byte(bad)); err == nil {
			t.Errorf("accepted malformed or unsupported manifest: %q", bad)
		}
	}
	if objects, err := parseKubeManifest([]byte("kind: Pod\nspec: {}\n---\nunknown")); len(objects) != 1 || err == nil {
		t.Fatalf("prior YAML document not preserved: %v %v", objects, err)
	}
}

func TestKubeStaticManifestYAML11Booleans(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{"yes", true}, {"On", true}, {"TRUE", true},
		{"NO", false}, {"Off", false}, {"false", false},
	} {
		data := "kind: Pod\nspec:\n  hostPID: " + tc.value + "\n  hostNetwork: " + tc.value +
			"\n  containers:\n  - name: sample\n    args: ['yes', \"off\"]\n    securityContext: {privileged: " + tc.value + "}\n"
		objects, err := parseKubeManifest([]byte(data))
		if err != nil || len(objects) != 1 {
			t.Fatalf("%q: objects=%v err=%v", tc.value, objects, err)
		}
		pod, err := objects[0].podSpec()
		if err != nil || pod.HostPID != tc.want || pod.HostNetwork != tc.want || pod.privileged() != tc.want ||
			strings.Join(pod.Containers[0].Args, ",") != "yes,off" {
			t.Errorf("%q: pod=%+v err=%v", tc.value, pod, err)
		}
	}
}

func TestKubeControllerTemplates(t *testing.T) {
	cases := []struct {
		raw   string
		score int
	}{
		{`{"kind":"DaemonSet","spec":{"template":{"spec":{"hostNetwork":true,"containers":[{"name":"node"}],"initContainers":[{"securityContext":{"privileged":true}}]}}}}`, 75},
		{`{"kind":"CronJob","spec":{"jobTemplate":{"spec":{"template":{"spec":{"hostPID":true,"containers":[{"command":["/usr/bin/nsenter"]}]}}}}}}`, 70},
		{`{"kind":"CronJob","spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"image":"busybox"}]}}}}}}`, 0},
	}
	for _, tc := range cases {
		var o kubeObject
		if err := json.Unmarshal([]byte(tc.raw), &o); err != nil {
			t.Fatal(err)
		}
		if pod, err := o.podSpec(); err != nil || pod.risk().Score != tc.score {
			t.Errorf("%s: %+v %v", tc.raw, pod, err)
		}
	}
}

func TestKubeRBACSignals(t *testing.T) {
	admin := kubeBinding{Kind: "ClusterRoleBinding", RoleRef: kubeRoleRef{"ClusterRole", "cluster-admin"}, Subjects: []kubeSubject{{Kind: "Group", Name: "system:masters"}}}
	if r, subjects := admin.risk(nil); r.Score != 0 || len(subjects) != 0 {
		t.Fatalf("standard system subject flagged: %+v", r)
	}
	admin.Subjects = append(admin.Subjects, kubeSubject{Kind: "User", Name: "customer"}, kubeSubject{Kind: "ServiceAccount", Name: "backup", Namespace: "ops"})
	if r, subjects := admin.risk(nil); r.Score != 75 || strings.Join(subjects, ",") != "User:customer,ServiceAccount:ops/backup" {
		t.Fatalf("admin binding: %+v %v", r, subjects)
	}
	for _, tc := range []struct {
		rule   kubeRule
		danger bool
	}{
		{kubeRule{Resources: []string{"secrets"}, Verbs: []string{"list"}}, true},
		{kubeRule{Resources: []string{"pods"}, Verbs: []string{"create"}}, false},
		{kubeRule{Resources: []string{"pods/exec"}, Verbs: []string{"create"}}, true},
		{kubeRule{Resources: []string{"*/exec"}, Verbs: []string{"create"}}, true},
		{kubeRule{Resources: []string{"*/attach"}, Verbs: []string{"get"}}, true},
		{kubeRule{Resources: []string{"*/attach"}, Verbs: []string{"list"}}, false},
		{kubeRule{Resources: []string{"roles"}, Verbs: []string{"escalate"}}, true},
		{kubeRule{Resources: []string{"clusterrolebindings"}, Verbs: []string{"patch"}}, true},
		{kubeRule{Resources: []string{"*"}, Verbs: []string{"*"}}, true},
	} {
		if got := (kubeRole{Rules: []kubeRule{tc.rule}}).dangerous(); got != tc.danger {
			t.Errorf("rule=%+v danger=%v", tc.rule, got)
		}
	}
	role := kubeRoleRef{"Role", "secret-reader"}
	b := kubeBinding{Kind: "RoleBinding", Metadata: kubeMetadata{Namespace: "prod"}, RoleRef: role, Subjects: []kubeSubject{{Kind: "ServiceAccount", Name: "job"}}}
	if r, _ := b.risk(map[kubeRoleRef]map[string]bool{role: {"test": true}}); r.Score != 0 {
		t.Fatalf("binding flagged for wrong namespace: %+v", r)
	}
	if r, subjects := b.risk(map[kubeRoleRef]map[string]bool{role: {"prod": true}}); r.Score != 60 || len(subjects) != 1 || subjects[0] != "ServiceAccount:prod/job" {
		t.Fatalf("custom role binding: %+v %v", r, subjects)
	}
}

func TestKubeRBACBroadSystemGroups(t *testing.T) {
	for _, name := range []string{"system:authenticated", "system:unauthenticated", "system:serviceaccounts"} {
		binding := kubeBinding{Kind: "ClusterRoleBinding", RoleRef: kubeRoleRef{"ClusterRole", "cluster-admin"}, Subjects: []kubeSubject{{Kind: "Group", Name: name}}}
		if r, subjects := binding.risk(nil); r.Score != 75 || len(subjects) != 1 || subjects[0] != "Group:"+name {
			t.Errorf("%s: risk=%+v subjects=%v", name, r, subjects)
		}
		binding.RoleRef.Name = "view"
		if r, subjects := binding.risk(nil); r.Score != 0 || len(subjects) != 0 {
			t.Errorf("non-dangerous role for %s: risk=%+v subjects=%v", name, r, subjects)
		}
	}
}

func TestKubeWebhookSignals(t *testing.T) {
	var c kubeWebhookConfig
	data := `{"webhooks":[
		{"name":"external","clientConfig":{"url":"https://webhook.example/callback?token=redact"},"rules":[{"resources":["*/*"]}]},
		{"name":"bad","clientConfig":{"url":"http://webhook.example"},"rules":[{"resources":["deployments"]}]},
		{"name":"service","clientConfig":{"service":{"name":"wh","namespace":"ops"}},"rules":[{"resources":["secrets"]}]},
		{"name":"normal","clientConfig":{"service":{"name":"wh","namespace":"ops"}},"rules":[{"resources":["deployments"]}]}
	]}`
	if err := json.Unmarshal([]byte(data), &c); err != nil {
		t.Fatal(err)
	}
	if f := c.findings(); len(f) != 3 || f[0].target != "webhook.example" || f[0].risk.Score != 100 || f[1].risk.Score != 65 || f[2].risk.Score != 45 {
		t.Fatalf("webhook findings: %+v", f)
	}
}

func TestKubeAuditSignals(t *testing.T) {
	for _, tc := range []struct {
		raw   string
		score int
	}{
		{`{"verb":"create","objectRef":{"resource":"pods","subresource":"exec"}}`, 45},
		{`{"verb":"connect","requestURI":"/api/v1/namespaces/ns/pods/p/attach?stdin=true"}`, 45},
		{`{"verb":"create","objectRef":{"resource":"pods"},"requestObject":{"spec":{"initContainers":[{"securityContext":{"privileged":true}}]}}}`, 70},
		{`{"verb":"create","objectRef":{"resource":"pods"},"requestObject":{"spec":{"containers":[{"securityContext":{"privileged":false}}]}}}`, 0},
		{`{"verb":"list","requestURI":"/api/v1/secrets","user":{"username":"system:anonymous"}}`, 75},
		{`{"verb":"get","requestURI":"/api/v1/namespaces/prod/secrets/s"}`, 40},
		{`{"verb":"patch","requestURI":"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/s"}`, 60},
		{`{"verb":"update","objectRef":{"resource":"mutatingwebhookconfigurations"}}`, 60},
		{`{"verb":"delete","objectRef":{"resource":"deployments"},"user":{"groups":["system:unauthenticated"]}}`, 35},
		{`{"verb":"get","requestURI":"/healthz","user":{"username":"system:anonymous"}}`, 0},
		{`{}`, 0},
	} {
		var event kubeAuditEvent
		if err := decodeRuntimeJSON([]byte(tc.raw), &event); err != nil {
			t.Fatal(err)
		}
		if r := event.risk(); r.Score != tc.score {
			t.Errorf("%s risk=%+v want %d", tc.raw, r, tc.score)
		}
	}
}
