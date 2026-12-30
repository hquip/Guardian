package container

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"guardian/collector/shared"
)

const KubernetesCategory = "Kubernetes"

type kubeMetadata struct{ Name, Namespace string }

type kubeContainer struct {
	Name, Image     string
	Command, Args   []string
	SecurityContext struct{ Privileged bool }
	VolumeMounts    []struct{ Name, MountPath, SubPath, SubPathExpr string }
}

type kubePodSpec struct {
	HostPID, HostNetwork                            bool
	Containers, InitContainers, EphemeralContainers []kubeContainer
	Volumes                                         []struct {
		Name     string
		HostPath *struct{ Path string }
	}
}

type kubePodTemplate struct{ Spec kubePodSpec }

type kubeObject struct {
	Kind     string
	Metadata kubeMetadata
	Spec     json.RawMessage
}

type kubeList[T any] struct{ Items []T }

func (o kubeObject) podSpec() (pod kubePodSpec, err error) {
	switch o.Kind {
	case "Pod", "":
		err = decodeRuntimeJSON(o.Spec, &pod)
	case "DaemonSet":
		var ds struct{ Template kubePodTemplate }
		err = decodeRuntimeJSON(o.Spec, &ds)
		pod = ds.Template.Spec
	case "CronJob":
		var cj struct {
			JobTemplate struct {
				Spec struct{ Template kubePodTemplate }
			}
		}
		err = decodeRuntimeJSON(o.Spec, &cj)
		pod = cj.JobTemplate.Spec.Template.Spec
	}
	return pod, err
}

func (m kubeMetadata) name() string {
	if m.Namespace == "" {
		return m.Name
	}
	return m.Namespace + "/" + m.Name
}

var suspiciousKubeImage = regexp.MustCompile("(?i)(^|[^a-z0-9])(xmrig|kinsing|kube-hunter|netcat|reverse-shell)([^a-z0-9]|$)")

func (p kubePodSpec) risk() (r shared.RiskAccumulator) {
	w := runtimeWorkload{hostPID: p.HostPID, hostNetwork: p.HostNetwork}
	var names []string
	for _, containers := range [][]kubeContainer{p.Containers, p.InitContainers, p.EphemeralContainers} {
		for _, c := range containers {
			w.privileged = w.privileged || c.SecurityContext.Privileged
			if command := strings.Join(c.Command, " ") + " " + strings.Join(c.Args, " "); suspiciousRuntimeCommand(command) {
				w.command = command
			}
			if suspiciousKubeImage.MatchString(c.Image) && len(names) < 5 {
				names = append(names, c.Name)
			}
		}
	}
	for _, v := range p.Volumes {
		if v.HostPath != nil {
			w.mounts = append(w.mounts, runtimeMount{Source: v.HostPath.Path, Destination: v.Name})
		}
	}
	r = w.risk()
	if len(names) > 0 {
		r.Add(40, "可疑容器镜像（容器: "+strings.Join(names, ", ")+"）")
	}
	return r
}

func (p kubePodSpec) privileged() bool {
	for _, containers := range [][]kubeContainer{p.Containers, p.InitContainers, p.EphemeralContainers} {
		for _, c := range containers {
			if c.SecurityContext.Privileged {
				return true
			}
		}
	}
	return false
}

type kubeSubject struct{ Kind, Name, Namespace string }

type kubeRoleRef struct{ Kind, Name string }

type kubeBinding struct {
	Kind     string
	Metadata kubeMetadata
	RoleRef  kubeRoleRef
	Subjects []kubeSubject
}

type kubeRule struct {
	APIGroups, Resources, Verbs, ResourceNames, NonResourceURLs []string
}

type kubeRole struct {
	Kind     string
	Metadata kubeMetadata
	Rules    []kubeRule
}

func anyKubeValue(values []string, targets ...string) bool {
	for _, v := range values {
		for _, target := range targets {
			if v == target {
				return true
			}
		}
	}
	return false
}

func (r kubeRole) dangerous() bool {
	for _, rule := range r.Rules {
		if anyKubeValue(rule.Verbs, "bind", "escalate", "impersonate") {
			return true
		}
		if anyKubeValue(rule.Resources, "*") && anyKubeValue(rule.Verbs, "*") ||
			anyKubeValue(rule.Resources, "secrets", "*") && anyKubeValue(rule.Verbs, "get", "list", "watch", "*") ||
			anyKubeValue(rule.Resources, "pods/exec", "pods/attach", "*/exec", "*/attach", "*") && anyKubeValue(rule.Verbs, "create", "get", "*") ||
			anyKubeValue(rule.Resources, "rolebindings", "clusterrolebindings", "mutatingwebhookconfigurations", "validatingwebhookconfigurations", "*") &&
				anyKubeValue(rule.Verbs, "create", "update", "patch", "*") {
			return true
		}
	}
	return false
}

func (b kubeBinding) risk(dangerousRoles map[kubeRoleRef]map[string]bool) (r shared.RiskAccumulator, subjects []string) {
	namespace := b.Metadata.Namespace
	if b.RoleRef.Kind == "ClusterRole" {
		namespace = ""
	}
	admin := b.RoleRef.Kind == "ClusterRole" && b.RoleRef.Name == "cluster-admin"
	high := admin || b.RoleRef.Kind == "ClusterRole" && anyKubeValue([]string{b.RoleRef.Name}, "admin", "edit") || dangerousRoles[b.RoleRef][namespace]
	if !high {
		return r, nil
	}
	broadGroup := false
	for _, s := range b.Subjects {
		broad := s.Kind == "Group" && anyKubeValue([]string{s.Name}, "system:authenticated", "system:unauthenticated", "system:serviceaccounts")
		if s.Name == "" || strings.HasPrefix(s.Name, "system:") && !broad {
			continue
		}
		broadGroup = broadGroup || broad
		name := s.Name
		if s.Kind == "ServiceAccount" {
			ns := s.Namespace
			if ns == "" {
				ns = b.Metadata.Namespace
			}
			if ns != "" {
				name = ns + "/" + name
			}
		}
		if len(subjects) < 20 {
			subjects = append(subjects, s.Kind+":"+name)
		}
	}
	if len(subjects) > 0 {
		who := "非系统主体"
		if broadGroup {
			who = "涵盖广泛的 Kubernetes 主体"
		}
		if admin && b.Kind == "ClusterRoleBinding" {
			r.Add(75, who+"绑定 cluster-admin（集群范围）")
		} else if admin {
			r.Add(65, who+"绑定 cluster-admin（命名空间范围）")
		} else {
			r.Add(60, who+"绑定高危 RBAC 角色: "+b.RoleRef.Name)
		}
	}
	return r, subjects
}

type kubeWebhookConfig struct {
	Kind     string
	Metadata kubeMetadata
	Webhooks []struct {
		Name         string
		ClientConfig struct {
			URL     string
			Service *struct{ Name, Namespace string }
		}
		Rules []struct{ Resources, Operations []string }
	}
}

type kubeWebhookFinding struct {
	name, target string
	risk         shared.RiskAccumulator
}

func (c kubeWebhookConfig) findings() (out []kubeWebhookFinding) {
	for _, w := range c.Webhooks {
		f := kubeWebhookFinding{name: w.Name}
		if w.ClientConfig.URL != "" {
			u, err := url.Parse(w.ClientConfig.URL)
			if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
				f.risk.Add(65, "Admission Webhook URL 无效、非 HTTPS 或包含用户信息")
			} else {
				f.target = u.Host
				f.risk.Add(55, "Admission Webhook 指向 URL 而非 Kubernetes Service，需核查其归属")
			}
		}
		if svc := w.ClientConfig.Service; svc != nil {
			if w.ClientConfig.URL != "" || svc.Name == "" || svc.Namespace == "" {
				f.risk.Add(35, "Admission Webhook Service 引用不完整或与 URL 并存")
			}
			if f.target == "" {
				f.target = svc.Namespace + "/" + svc.Name
			}
		} else if w.ClientConfig.URL == "" {
			f.risk.Add(35, "Admission Webhook 未配置有效目标")
		}
		for _, rule := range w.Rules {
			if anyKubeValue(rule.Resources, "secrets", "secrets/*", "pods", "pods/*", "pods/exec", "pods/attach", "*", "*/*") {
				f.risk.Add(45, "Admission Webhook 拦截 Secrets、Pods 或通配资源")
				break
			}
		}
		if len(f.risk.Reasons) > 0 {
			out = append(out, f)
		}
	}
	return out
}

type kubeAuditEvent struct {
	AuditID, Stage, Verb, RequestURI string
	User                             struct {
		Username string
		Groups   []string
	}
	ObjectRef      struct{ Resource, Subresource, Namespace, Name string }
	ResponseStatus struct{ Code int }
	RequestObject  json.RawMessage
}

func (e kubeAuditEvent) outcomeRank() int {
	if e.ResponseStatus.Code == 0 {
		return 0
	}
	switch e.Stage {
	case "ResponseComplete", "Panic":
		return 3
	case "ResponseStarted":
		return 2
	default:
		return 1
	}
}

func (e kubeAuditEvent) risk() (r shared.RiskAccumulator) {
	obj := e.ObjectRef
	if obj.Resource == "" {
		obj.Resource, obj.Subresource = kubeAuditResource(e.RequestURI)
	}
	write := anyKubeValue([]string{e.Verb}, "create", "update", "patch", "delete", "deletecollection")
	read := anyKubeValue([]string{e.Verb}, "get", "list", "watch")
	if obj.Resource == "pods" && anyKubeValue([]string{obj.Subresource}, "exec", "attach") {
		r.Add(45, "Kubernetes 审计: pods/"+obj.Subresource)
	}
	if obj.Resource == "pods" && obj.Subresource == "" && e.Verb == "create" {
		var pod kubeObject
		if len(e.RequestObject) > 0 && decodeRuntimeJSON(e.RequestObject, &pod) == nil {
			if spec, err := pod.podSpec(); err == nil && spec.privileged() {
				r.Add(70, "Kubernetes 审计: 创建特权 Pod")
			}
		}
	}
	if obj.Resource == "secrets" && read {
		r.Add(40, "Kubernetes 审计: 读取或列举 Secrets")
	}
	if write && anyKubeValue([]string{obj.Resource}, "clusterrolebindings", "mutatingwebhookconfigurations", "validatingwebhookconfigurations") {
		r.Add(60, "Kubernetes 审计: 修改 "+obj.Resource)
	}
	anonymous := e.User.Username == "system:anonymous" || e.User.Username == "anonymous" || anyKubeValue(e.User.Groups, "system:unauthenticated")
	if anonymous && (r.Score > 0 || obj.Resource != "" && write) {
		r.Add(35, "Kubernetes 审计: 匿名主体执行或尝试高危操作")
	}
	return r
}

func kubeAuditResource(uri string) (resource, subresource string) {
	u, err := url.ParseRequestURI(uri)
	if err != nil {
		return "", ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	i := 0
	switch {
	case len(parts) >= 3 && parts[0] == "api":
		i = 2
	case len(parts) >= 4 && parts[0] == "apis":
		i = 3
	default:
		return "", ""
	}
	if parts[i] == "namespaces" && len(parts) >= i+3 {
		i += 2
	}
	resource = parts[i]
	if len(parts) > i+2 {
		subresource = parts[i+2]
	}
	return resource, subresource
}

func parseKubeManifest(data []byte) ([]kubeObject, error) {
	data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}))
	if len(data) == 0 {
		return nil, nil
	}
	var out []kubeObject
	if data[0] == '{' && json.Valid(data) {
		var obj kubeObject
		err := decodeRuntimeJSON(data, &obj)
		if err == nil {
			out = append(out, obj)
		}
		return out, err
	}
	nodes, parseErr := parseKubeYAML(data)
	for _, node := range nodes {
		raw, err := json.Marshal(node)
		if err != nil {
			return out, err
		}
		var obj kubeObject
		if err := decodeRuntimeJSON(raw, &obj); err != nil {
			return out, err
		}
		out = append(out, obj)
	}
	return out, parseErr
}
