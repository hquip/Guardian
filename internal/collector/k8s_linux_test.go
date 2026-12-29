//go:build linux

package collector

import (
	"os"
	"strings"
	"testing"
)

func TestCollectKubernetesSources(t *testing.T) {
	s, tr := runtimeTestScope(t)
	runtimeTestFile(t, s.root, "/etc/kubernetes/manifests/local.yaml", "kind: Pod\nmetadata: {name: local}\nspec:\n  hostPID: true\n", 0o644)
	runtimeTestFile(t, s.root, "/etc/kubernetes/manifests/empty.yaml", "# empty\n", 0o644)
	runtimeTestFile(t, s.root, "/etc/kubernetes/manifests/invalid.yml", "kind: Pod\nspec: {broken", 0o644)
	runtimeTestFile(t, s.root, "/etc/kubernetes/manifests/ignored.backup", "kind: Pod\nspec: {hostPID: true}\n", 0o644)
	runtimeTestFile(t, s.root, "bin/kubectl", `#!/bin/sh
case "$2" in
  daemonset) printf '%s\n' '{"items":[{"metadata":{"namespace":"prod","name":"agent"},"spec":{"template":{"spec":{"hostPID":true}}}}]}' ;;
  clusterroles) printf '%s\n' '{"items":[{"metadata":{"name":"secrets"},"rules":[{"verbs":["get"],"resources":["secrets"]}]}]}' ;;
  clusterrolebindings) printf '%s\n' '{"items":[{"metadata":{"name":"grant"},"roleRef":{"kind":"ClusterRole","name":"secrets"},"subjects":[{"kind":"User","name":"auditor"}]}]}' ;;
  validatingwebhookconfigurations) printf '%s\n' '{"items":[{"metadata":{"name":"external"},"webhooks":[{"name":"test","clientConfig":{"url":"https://webhook.example/credentials?token=redact"}}]}]}' ;;
  cronjob|roles|rolebindings|mutatingwebhookconfigurations) printf '%s\n' 'Error from server (Forbidden)' >&2; exit 1 ;;
  *) exit 2 ;;
esac
`, 0o755)
	static := s.collectStaticPods()
	if len(static) != 1 || !strings.Contains(static[0].Name, "local") {
		t.Fatalf("static pods=%+v", static)
	}
	out := s.collectKubernetesAPI()
	if len(out) != 3 || out[0].Name != "DaemonSet prod/agent" || out[1].Command != "User:auditor" || out[2].Command != "webhook.example" {
		t.Fatalf("API findings=%+v", out)
	}
	checkRuntimeStatus(t, tr, "/etc/kubernetes/manifests/empty.yaml", SourceRead)
	checkRuntimeStatus(t, tr, "/etc/kubernetes/manifests/invalid.yml", SourceRead)
	for _, source := range []string{"daemonset -A", "clusterroles", "clusterrolebindings", "validatingwebhookconfigurations"} {
		checkRuntimeStatus(t, tr, "kubectl get "+source, SourceRead)
	}
	for _, source := range []string{"cronjob -A", "roles -A", "rolebindings -A", "mutatingwebhookconfigurations"} {
		checkRuntimeStatus(t, tr, "kubectl get "+source, SourceNoPermission)
	}
}

func TestCollectStaticPodsFollowsManifestSymlinks(t *testing.T) {
	s, tr := runtimeTestScope(t)
	const dir = "/etc/kubernetes/manifests/"
	runtimeTestFile(t, s.root, "/etc/kubernetes/target.json", `{"kind":"Pod","metadata":{"name":"linked"},"spec":{"hostPID":true}}`, 0o644)
	if err := os.MkdirAll(s.path(dir), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"pod.yaml": "../target.json", "missing.yml": "../missing", "directory.json": "../", "ignored.backup": "../target.json",
	} {
		if err := os.Symlink(target, s.path(dir+name)); err != nil {
			t.Fatal(err)
		}
	}
	got := s.collectStaticPods()
	if len(got) != 1 || got[0].Name != "静态 Pod linked" || got[0].Location != dir+"pod.yaml" {
		t.Fatalf("static pods=%+v", got)
	}
	checkRuntimeStatus(t, tr, dir+"pod.yaml", SourceRead)
	checkRuntimeStatus(t, tr, dir+"missing.yml", SourceNotFound)
}

func TestCollectKubernetesAuditFile(t *testing.T) {
	s, tr := runtimeTestScope(t)
	const name = "/var/log/kubernetes/audit.log"
	const event = `{"auditID":"key","verb":"get","objectRef":{"resource":"secrets"},"requestObject":{"data":"not-for-report"},"responseStatus":{"code":403}}`
	runtimeTestFile(t, s.root, name, strings.Repeat("{}\n", kubeAuditLines)+"invalid JSON\n"+event+"\n"+event+"\n", 0o644)
	got := s.collectKubernetesAudit()
	if len(got) != 1 || strings.Contains(got[0].Command, "not-for-report") || !strings.Contains(got[0].Command, "HTTP 403") ||
		!strings.HasSuffix(got[0].Location, ":16386") {
		t.Fatalf("audit findings=%+v", got)
	}
	checkRuntimeStatus(t, tr, name, SourceHitLimit)
	checkRuntimeStatus(t, tr, "/var/log/kube-apiserver/audit.log", SourceNotFound)
	runtimeTestFile(t, s.root, "/empty.log", "", 0o644)
	results := kubeAuditResults{seen: make(map[string]kubeAuditPosition)}
	s.auditFile("/empty.log", &results)
	if len(results.items) != 0 {
		t.Fatalf("empty audit log=%+v", results.items)
	}
	checkRuntimeStatus(t, tr, "/empty.log", SourceRead)
}

func TestCollectKubernetesAuditPreservesHTTPOutcome(t *testing.T) {
	s, tr := runtimeTestScope(t)
	const first = "/var/log/kubernetes/audit.log"
	const second = "/var/log/kube-apiserver/audit.log"
	runtimeTestFile(t, s.root, first, `{"auditID":"same","stage":"RequestReceived","verb":"get","objectRef":{"resource":"secrets"}}
{"auditID":"same","stage":"ResponseStarted","verb":"get","objectRef":{"resource":"secrets"},"responseStatus":{"code":200}}
`, 0o644)
	runtimeTestFile(t, s.root, second, `{"auditID":"same","stage":"ResponseComplete","verb":"get","objectRef":{"resource":"secrets"},"responseStatus":{"code":403}}
{"auditID":"same","stage":"ResponseStarted","verb":"get","objectRef":{"resource":"secrets"},"responseStatus":{"code":200}}
`, 0o644)
	got := s.collectKubernetesAudit()
	if len(got) != 1 || !strings.Contains(got[0].Command, "HTTP 403") || got[0].Location != second+":1" {
		t.Fatalf("audit findings=%+v", got)
	}
	checkRuntimeStatus(t, tr, first, SourceRead)
	checkRuntimeStatus(t, tr, second, SourceRead)
}
