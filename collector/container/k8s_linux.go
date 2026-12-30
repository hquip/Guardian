//go:build linux

package container

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func (s RuntimeSources) collectStaticPods() (out []model.PersistenceItem) {
	s.staticManifests(func(name string, o kubeObject, pod kubePodSpec) {
		r := pod.risk()
		if len(r.Reasons) > 0 {
			out = append(out, shared.ScoredPersistence(KubernetesCategory, "静态 Pod "+o.Metadata.name(), "", name, r))
		}
	})
	return out
}

func (s RuntimeSources) staticManifests(visit func(string, kubeObject, kubePodSpec)) {
	const manifests = "/etc/kubernetes/manifests"
	s.entries(manifests, 256, func(e os.DirEntry) {
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".yaml" && ext != ".yml" && ext != ".json" {
			return
		}
		name := filepath.Join(manifests, e.Name())
		follow := e.Type()&os.ModeSymlink != 0
		if follow {
			info, err := os.Stat(s.Path(name))
			if err != nil {
				s.FileError(name, err)
				return
			}
			if !info.Mode().IsRegular() {
				return
			}
		} else if !e.Type().IsRegular() {
			return
		}
		s.readRuntimeFile(name, runtimeFileLimit, follow, func(data []byte) (int, error) {
			objects, parseErr := parseKubeManifest(data)
			count := 0
			for _, o := range objects {
				if o.Kind != "Pod" && o.Kind != "" {
					continue
				}
				pod, err := o.podSpec()
				if err != nil {
					parseErr = err
					continue
				}
				count++
				visit(name, o, pod)
			}
			return count, parseErr
		})
	})
}

func kubeListParser[T any](visit func(T) error) func([]byte, bool) (int, bool, error) {
	return func(data []byte, partial bool) (int, bool, error) {
		if partial {
			return 0, false, nil
		}
		var list kubeList[T]
		if err := decodeRuntimeJSON(data, &list); err != nil {
			return 0, false, err
		}
		limited := len(list.Items) > runtimeObjectLimit
		items := list.Items[:min(len(list.Items), runtimeObjectLimit)]
		var parseErr error
		for _, item := range items {
			if err := visit(item); err != nil {
				parseErr = err
			}
		}
		return len(items), limited, parseErr
	}
}

func (s RuntimeSources) collectKubernetesAPI() (out []model.PersistenceItem) {
	ctx, cancel := context.WithTimeout(context.Background(), 56*time.Second)
	defer cancel()
	type kubeResource struct {
		resource, kind string
		allNamespaces  bool
	}
	kubectl := func(r kubeResource, parse func([]byte, bool) (int, bool, error)) {
		args := []string{"get", r.resource, "-o", "json", "--request-timeout=4s"}
		source := "kubectl get " + r.resource
		if r.allNamespaces {
			args = append(args, "-A")
			source += " -A"
		}
		s.command(ctx, source, "kubectl", args, parse)
	}
	for _, resource := range []kubeResource{{"daemonset", "DaemonSet", true}, {"cronjob", "CronJob", true}} {
		kubectl(resource, kubeListParser(func(o kubeObject) error {
			o.Kind = resource.kind
			pod, err := o.podSpec()
			if err != nil {
				return err
			}
			r := pod.risk()
			if len(r.Reasons) > 0 {
				out = append(out, shared.ScoredPersistence(KubernetesCategory, o.Kind+" "+o.Metadata.name(), "", "kubectl get "+resource.resource, r))
			}
			return nil
		}))
	}
	roles := map[kubeRoleRef]map[string]bool{}
	for _, resource := range []kubeResource{{"roles", "Role", true}, {"clusterroles", "ClusterRole", false}} {
		kubectl(resource, kubeListParser(func(r kubeRole) error {
			if r.dangerous() {
				ref := kubeRoleRef{Kind: resource.kind, Name: r.Metadata.Name}
				if roles[ref] == nil {
					roles[ref] = map[string]bool{}
				}
				roles[ref][r.Metadata.Namespace] = true
			}
			return nil
		}))
	}
	for _, resource := range []kubeResource{{"clusterrolebindings", "ClusterRoleBinding", false}, {"rolebindings", "RoleBinding", true}} {
		kubectl(resource, kubeListParser(func(b kubeBinding) error {
			b.Kind = resource.kind
			r, subjects := b.risk(roles)
			if len(subjects) > 0 {
				out = append(out, shared.ScoredPersistence(KubernetesCategory, b.Kind+" "+b.Metadata.name(), strings.Join(subjects, ", "), "kubectl get "+resource.resource, r))
			}
			return nil
		}))
	}
	for _, resource := range []kubeResource{{"mutatingwebhookconfigurations", "MutatingWebhookConfiguration", false}, {"validatingwebhookconfigurations", "ValidatingWebhookConfiguration", false}} {
		kubectl(resource, kubeListParser(func(c kubeWebhookConfig) error {
			for _, f := range c.findings() {
				out = append(out, shared.ScoredPersistence(KubernetesCategory, resource.kind+" "+c.Metadata.name()+"/"+f.name, f.target, "kubectl get "+resource.resource, f.risk))
			}
			return nil
		}))
	}
	return out
}

func (s RuntimeSources) collectKubernetesAudit() []model.PersistenceItem {
	results := kubeAuditResults{seen: make(map[string]kubeAuditPosition)}
	paths := s.kubeAuditPaths()
	paths = append(paths,
		"/var/log/kubernetes/audit.log",
		"/var/log/kubernetes/audit/audit.log",
		"/var/log/kube-apiserver/audit.log",
		"/var/log/audit/kube-apiserver.log",
		"/var/log/kube-apiserver-audit.log",
		"/var/log/audit/kube-apiserver-audit.log",
		"/var/log/apiserver/audit.log",
	)
	s.scanKubeAuditLogs(paths, &results)
	return results.items
}

type kubeAuditResults struct {
	items []model.PersistenceItem
	seen  map[string]kubeAuditPosition
}

type kubeAuditPosition struct {
	index, outcomeRank int
}

const (
	kubeAuditBytes    = 16 << 20
	kubeAuditLines    = 16384
	kubeAuditFindings = 1024
)

func (s RuntimeSources) auditFile(name string, results *kubeAuditResults) {
	f, err := s.open(name)
	if err != nil {
		s.FileError(name, err)
		return
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		s.FileError(name, err)
		return
	}
	skip := ""
	var reader io.Reader = f
	compressed := strings.HasSuffix(name, ".gz")
	tail := !compressed && stat.Size() > kubeAuditBytes
	if compressed {
		z, err := gzip.NewReader(io.LimitReader(f, kubeAuditBytes+1))
		if err != nil {
			s.src.Read(name, 0, "gzip 解析失败: "+err.Error())
			return
		}
		defer z.Close()
		reader = z
	} else if tail {
		if _, err = f.Seek(stat.Size()-kubeAuditBytes, io.SeekStart); err != nil {
			s.FileError(name, err)
			return
		}
		skip = "仅检查文件尾部"
	}
	data, err := io.ReadAll(io.LimitReader(reader, kubeAuditBytes+1))
	if err != nil && !compressed {
		s.FileError(name, err)
		return
	}
	var compressionError string
	if err != nil {
		if stat.Size() > kubeAuditBytes {
			skip = "压缩文件字节上限"
		} else {
			compressionError = "gzip 解析失败: " + err.Error()
		}
	}
	if len(data) > kubeAuditBytes {
		data = data[:kubeAuditBytes]
		skip = "字节上限"
	}
	if compressed && (err != nil || skip != "") && !bytes.HasSuffix(data, []byte{'\n'}) {
		i := bytes.LastIndexByte(data, '\n')
		data = data[:i+1]
	}
	if tail {
		_, data, _ = bytes.Cut(data, []byte{'\n'})
	}
	data = bytes.TrimSuffix(data, []byte{'\n'})
	offset := 0
	if total := bytes.Count(data, []byte{'\n'}) + 1; total > kubeAuditLines {
		offset = total - kubeAuditLines
		for range offset {
			_, data, _ = bytes.Cut(data, []byte{'\n'})
		}
		skip = "行数上限，仅检查尾部"
	}
	lines := bytes.Split(data, []byte{'\n'})
	malformed, count := 0, 0
	initialCount := len(results.items)
	for i, line := range lines {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if len(line) > runtimeFileLimit {
			skip = "至少一条审计记录超过字节上限"
			continue
		}
		count++
		var e kubeAuditEvent
		if err := decodeRuntimeJSON(line, &e); err != nil {
			malformed++
			continue
		}
		r := e.risk()
		if len(r.Reasons) == 0 {
			continue
		}
		// 同一 API 请求可记录多个阶段；保留能提供独立判据的记录。
		key := e.AuditID + "\x00" + strings.Join(r.Reasons, "\x00")
		outcomeRank := e.outcomeRank()
		position, duplicate := results.seen[key]
		if duplicate && outcomeRank <= position.outcomeRank {
			continue
		}
		if !duplicate && len(results.items)-initialCount == kubeAuditFindings {
			skip = "高危记录数上限"
			continue
		}
		where := fmt.Sprintf("%s:%d", name, i+1+offset)
		if tail {
			where = fmt.Sprintf("%s (尾部片段行 %d)", name, i+1+offset)
		}
		resource := e.ObjectRef.Resource
		if resource == "" {
			resource, _ = kubeAuditResource(e.RequestURI)
		}
		summary := strings.TrimSpace(e.Verb + " " + resource + " " + e.ObjectRef.Namespace + " " + e.ObjectRef.Name + " " + e.User.Username)
		if e.ResponseStatus.Code != 0 {
			summary += fmt.Sprintf(" (HTTP %d)", e.ResponseStatus.Code)
		}
		item := shared.ScoredPersistence(KubernetesCategory, "Kubernetes 审计", summary, where, r)
		if duplicate {
			results.items[position.index] = item
		} else {
			position.index = len(results.items)
			results.items = append(results.items, item)
		}
		if e.AuditID != "" {
			position.outcomeRank = outcomeRank
			results.seen[key] = position
		}
	}
	detail := compressionError
	if malformed > 0 {
		if detail != "" {
			detail += "；"
		}
		detail += fmt.Sprintf("%d 行 JSON 解析失败", malformed)
	}
	if skip != "" {
		if detail != "" {
			skip += "；" + detail
		}
		s.src.HitLimit(name, count, skip)
	} else {
		s.src.Read(name, count, detail)
	}
}
