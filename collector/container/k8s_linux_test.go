//go:build linux

package container

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"strings"
	"testing"

	"guardian/model"
)

func TestCollectKubernetesCustomAndRotatedAuditLogs(t *testing.T) {
	s, tr := runtimeTestScope(t)
	const base = "/host/log/custom.log"
	runtimeTestFile(t, s.root, "/etc/kubernetes/manifests/control.yaml", `
kind: Pod
metadata: {name: control}
spec:
  containers:
  - name: kube-apiserver
    command: [kube-apiserver]
    args: [--audit-log-path=/logs/custom.log]
    volumeMounts:
    - {name: audit, mountPath: /logs}
  volumes:
  - name: audit
    hostPath: {path: /host/log}
`, 0o644)
	runtimeTestFile(t, s.root, "/proc/123/comm", "kube-apiserver\n", 0o644)
	runtimeTestFile(t, s.root, "/proc/123/cmdline", "kube-apiserver\x00--audit-log-path\x00/other/log.json\x00", 0o644)
	runtimeTestFile(t, s.root, "/proc/456/comm", "unrelated\n", 0o644)
	runtimeTestFile(t, s.root, "/proc/456/cmdline", "unrelated\x00--audit-log-path=/ignored.log\x00", 0o644)
	event := func(id, name string, code int) string {
		return fmt.Sprintf("{\"auditID\":%q,\"verb\":\"get\",\"objectRef\":{\"resource\":\"secrets\",\"name\":%q},\"responseStatus\":{\"code\":%d}}\n", id, name, code)
	}
	for _, fixture := range []struct{ path, event string }{
		{base, event("one", "current", 200)},
		{base + ".1", event("two", "numbered", 0)},
		{"/host/log/custom-2026-01-01.log.gz", event("two", "numbered", 403)},
		{base + ".2.gz", event("three", "numbered-gzip", 200)},
		{base + ".3.gz", "invalid gzip"},
		{"/other/log.json", event("four", "process", 200)},
		{"/ignored.log", event("ignored", "ignored", 200)},
		{"/host/log/different-2026.log", event("ignored", "unrelated", 200)},
	} {
		data := fixture.event
		if strings.HasSuffix(fixture.path, ".gz") && data != "invalid gzip" {
			var compressed bytes.Buffer
			z := gzip.NewWriter(&compressed)
			if _, err := z.Write([]byte(data)); err != nil {
				t.Fatal(err)
			}
			if err := z.Close(); err != nil {
				t.Fatal(err)
			}
			data = compressed.String()
		}
		runtimeTestFile(t, s.root, fixture.path, data, 0o644)
	}
	got := s.collectKubernetesAudit()
	if len(got) != 4 {
		t.Fatalf("audit=%+v", got)
	}
	for _, item := range got {
		if strings.Contains(item.Command, "numbered ") && !strings.Contains(item.Command, "(HTTP 403)") {
			t.Fatalf("deduplicated audit lost outcome: %+v", item)
		}
	}
	checkRuntimeStatus(t, tr, base, model.SourceRead)
	checkRuntimeStatus(t, tr, "/other/log.json", model.SourceRead)
	checkRuntimeStatus(t, tr, base+".3.gz", model.SourceRead)
}

func TestKubeAuditRotationLimit(t *testing.T) {
	s, tr := runtimeTestScope(t)
	const base = "/audit/audit.log"
	for i := 1; i <= 64; i++ {
		runtimeTestFile(t, s.root, fmt.Sprintf("%s.%d", base, i), "", 0o644)
	}
	s.scanKubeAuditLogs([]string{base, base}, &kubeAuditResults{seen: make(map[string]kubeAuditPosition)})
	checkRuntimeStatus(t, tr, "Kubernetes 审计日志", model.SourceHitLimit)
	checkRuntimeStatus(t, tr, base, model.SourceNotFound)
}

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
	checkRuntimeStatus(t, tr, "/etc/kubernetes/manifests/empty.yaml", model.SourceRead)
	checkRuntimeStatus(t, tr, "/etc/kubernetes/manifests/invalid.yml", model.SourceRead)
	for _, source := range []string{"daemonset -A", "clusterroles", "clusterrolebindings", "validatingwebhookconfigurations"} {
		checkRuntimeStatus(t, tr, "kubectl get "+source, model.SourceRead)
	}
	for _, source := range []string{"cronjob -A", "roles -A", "rolebindings -A", "mutatingwebhookconfigurations"} {
		checkRuntimeStatus(t, tr, "kubectl get "+source, model.SourceNoPermission)
	}
}

func TestCollectStaticPodsFollowsManifestSymlinks(t *testing.T) {
	s, tr := runtimeTestScope(t)
	const dir = "/etc/kubernetes/manifests/"
	runtimeTestFile(t, s.root, "/etc/kubernetes/target.json", `{"kind":"Pod","metadata":{"name":"linked"},"spec":{"hostPID":true}}`, 0o644)
	if err := os.MkdirAll(s.Path(dir), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"pod.yaml": "../target.json", "missing.yml": "../missing", "directory.json": "../", "ignored.backup": "../target.json",
	} {
		if err := os.Symlink(target, s.Path(dir+name)); err != nil {
			t.Fatal(err)
		}
	}
	got := s.collectStaticPods()
	if len(got) != 1 || got[0].Name != "静态 Pod linked" || got[0].Location != dir+"pod.yaml" {
		t.Fatalf("static pods=%+v", got)
	}
	checkRuntimeStatus(t, tr, dir+"pod.yaml", model.SourceRead)
	checkRuntimeStatus(t, tr, dir+"missing.yml", model.SourceNotFound)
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
	checkRuntimeStatus(t, tr, name, model.SourceHitLimit)
	checkRuntimeStatus(t, tr, "/var/log/kube-apiserver/audit.log", model.SourceNotFound)
	runtimeTestFile(t, s.root, "/empty.log", "", 0o644)
	results := kubeAuditResults{seen: make(map[string]kubeAuditPosition)}
	s.auditFile("/empty.log", &results)
	if len(results.items) != 0 {
		t.Fatalf("empty audit log=%+v", results.items)
	}
	checkRuntimeStatus(t, tr, "/empty.log", model.SourceRead)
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
	checkRuntimeStatus(t, tr, first, model.SourceRead)
	checkRuntimeStatus(t, tr, second, model.SourceRead)
}

func TestKubernetesAPIOptIn(t *testing.T) {
	s, tr := runtimeTestScope(t)
	runtimeTestFile(t, s.root, "bin/kubectl", `#!/bin/sh
echo 'The connection to the server 192.0.2.1:6443 was refused - connection refused' >&2
exit 1
`, 0o755)
	s.collectContainers()
	for _, status := range tr.List() {
		if strings.HasPrefix(status.Source, "kubectl ") {
			t.Fatalf("kubectl ran without opt-in: %+v", status)
		}
	}

	SetK8sAPI(true)
	defer SetK8sAPI(false)
	s.collectContainers()
	checkRuntimeStatus(t, tr, "kubectl get daemonset -A", model.SourceMissingDep)
}
