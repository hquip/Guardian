package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

type Sigma struct {
	Title, ID, Level, Source string
	Tags                     []string
	stream                   string
	service                  string
	match                    func(SigmaEvent) bool
}

type SigmaEvent struct {
	Stream, Channel, Time, Message string
	RecordKey                      string
	EventID                        int
	Fields                         map[string]string
	schemaOnly                     bool
}

type SigmaObserver func(SigmaEvent)

const (
	SigmaWindowsProcess = "windows/process_creation"
	SigmaLinuxProcess   = "linux/process_creation"
	SigmaAuditd         = "linux/auditd"
	SigmaAuth           = "linux/auth"
	SigmaWeb            = "webserver"
)

type sigmaDocument struct {
	Title, ID, Level string
	Tags             []string
	Logsource        struct {
		Category, Product, Service string
	}
	Detection   yaml.Node
	Correlation yaml.Node
	Action      string
}

func LoadSigma(path string) (out []*Sigma, issues []Issue) {
	issues = Load(path, []string{".yml", ".yaml"}, func(source string, data []byte) []Issue {
		r, skipped := ParseSigma(source, data)
		out = append(out, r...)
		return skipped
	})
	return
}

func ParseSigma(source string, data []byte) (out []*Sigma, issues []Issue) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for i := 1; ; i++ {
		var node yaml.Node
		err := dec.Decode(&node)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			issues = append(issues, Issue{source, fmt.Sprintf("document %d", i), err.Error()})
			break
		}
		if len(node.Content) == 0 || node.Content[0].Tag == "!!null" {
			continue
		}
		var raw sigmaDocument
		err = node.Decode(&raw)
		name := raw.Title
		if name == "" {
			name = fmt.Sprintf("document %d", i)
		}
		var r *Sigma
		if err == nil {
			r, err = raw.compile(source)
		}
		if err != nil {
			issues = append(issues, Issue{source, name, err.Error()})
		} else {
			out = append(out, r)
		}
	}
	if len(out)+len(issues) == 0 {
		issues = append(issues, Issue{Source: source, Reason: "no Sigma rules found"})
	}
	return
}

func (d sigmaDocument) compile(source string) (*Sigma, error) {
	if d.Action != "" || d.Correlation.Kind != 0 {
		return nil, fmt.Errorf("Sigma collections/actions and correlation rules are unsupported")
	}
	if d.Title == "" || d.Detection.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("missing title or detection map")
	}
	stream := sigmaStream(d.Logsource.Product, d.Logsource.Service, d.Logsource.Category)
	if stream == "" {
		return nil, fmt.Errorf("unmapped logsource product=%q service=%q category=%q", d.Logsource.Product, d.Logsource.Service, d.Logsource.Category)
	}
	selections := map[string]sigmaPredicate{}
	var expr []string
	var seenCondition bool
	for i := 0; i < len(d.Detection.Content); i += 2 {
		k, n := d.Detection.Content[i], d.Detection.Content[i+1]
		if k.Tag != "!!str" {
			return nil, fmt.Errorf("invalid selection name")
		}
		switch k.Value {
		case "condition":
			if seenCondition {
				return nil, fmt.Errorf("duplicate condition")
			}
			seenCondition = true
			switch n.Kind {
			case yaml.ScalarNode:
				expr = append(expr, n.Value)
			case yaml.SequenceNode:
				for _, child := range n.Content {
					if child.Tag != "!!str" {
						return nil, fmt.Errorf("invalid condition list")
					}
					expr = append(expr, child.Value)
				}
			default:
				return nil, fmt.Errorf("unsupported condition format")
			}
		case "timeframe":
			return nil, fmt.Errorf("deprecated timeframe requires correlation")
		default:
			if _, seen := selections[k.Value]; seen {
				return nil, fmt.Errorf("duplicate selection %q", k.Value)
			}
			p, err := compileSigmaSelection(n, stream, 0)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", k.Value, err)
			}
			selections[k.Value] = p
		}
	}
	if len(expr) == 0 || len(selections) == 0 {
		return nil, fmt.Errorf("missing condition or selections")
	}
	var predicates []sigmaPredicate
	for _, cond := range expr {
		p, err := parseSigmaCondition(cond, selections)
		if err != nil {
			return nil, err
		}
		predicates = append(predicates, p)
	}
	predicate := sigmaGroup(predicates, false)
	if strings.HasPrefix(stream, "windows/") && !sigmaWindowsCollects(stream, predicate) {
		return nil, fmt.Errorf("Windows channel or EventID not collected for %s", stream)
	}
	return &Sigma{Title: d.Title, ID: d.ID, Level: strings.ToLower(d.Level), Source: source, Tags: d.Tags,
		stream: stream, service: d.Logsource.Service, match: func(e SigmaEvent) bool { return predicate(e) == sigmaTrue }}, nil
}

func sigmaStream(product, service, category string) string {
	switch strings.ToLower(product) {
	case "windows":
		if service == "" && category == "process_creation" {
			return SigmaWindowsProcess
		}
		if category == "" {
			switch service {
			case "security", "system", "sysmon", "powershell", "powershell-classic", "application", "windefend", "taskscheduler", "wmi":
				return "windows/" + service
			}
		}
		if service == "" {
			switch category {
			case "process_access", "network_connection", "image_load", "create_remote_thread", "file_event", "registry_set", "registry_event", "dns_query", "wmi_event",
				"ps_script", "ps_module", "ps_classic_start", "ps_classic_provider_start", "ps_classic_script":
				return "windows/" + category
			}
		}
	case "linux":
		if service == "" && category == "process_creation" {
			return SigmaLinuxProcess
		}
		if category == "" {
			switch service {
			case "auditd":
				return SigmaAuditd
			case "auth", "sshd", "sudo":
				return SigmaAuth
			}
		}
	case "":
		if category == "webserver" && service == "" {
			return SigmaWeb
		}
	}
	return ""
}

func (r *Sigma) IsWeb() bool { return r.stream == SigmaWeb }

func (r *Sigma) Matches(e SigmaEvent) bool {
	if r.stream == SigmaAuth && r.service != "" && r.service != "auth" && r.service != e.Fields["provider_name"] {
		return false
	}
	return slices.Contains(sigmaEventStreams(e), r.stream) && r.match(e)
}

func sigmaEventStreams(e SigmaEvent) []string {
	if e.Stream == SigmaAuditd && e.Fields["type"] == "EXECVE" {
		return []string{SigmaAuditd, SigmaLinuxProcess}
	}
	if e.Stream != "" {
		return []string{e.Stream}
	}
	var channel, category string
	switch strings.ToLower(e.Channel) {
	case "security":
		channel = "security"
		if e.EventID == 4688 {
			category = "process_creation"
		}
	case "system", "application":
		channel = strings.ToLower(e.Channel)
	case "microsoft-windows-sysmon/operational":
		channel = "sysmon"
		category = map[int]string{1: "process_creation", 3: "network_connection", 7: "image_load", 8: "create_remote_thread", 10: "process_access", 11: "file_event", 13: "registry_set", 22: "dns_query", 19: "wmi_event", 20: "wmi_event", 21: "wmi_event"}[e.EventID]
		if e.EventID == 12 || e.EventID == 14 {
			category = "registry_event"
		} else if e.EventID == 13 {
			return []string{"windows/sysmon", "windows/registry_event", "windows/registry_set"}
		}
	case "microsoft-windows-powershell/operational", "powershellcore/operational":
		channel = "powershell"
		switch e.EventID {
		case SigmaPowerShellScriptID:
			category = "ps_script"
		case SigmaPowerShellModuleID:
			category = "ps_module"
		}
	case "windows powershell":
		channel = "powershell-classic"
		switch e.EventID {
		case 400:
			category = "ps_classic_start"
		case 600:
			category = "ps_classic_provider_start"
		case 800:
			category = "ps_classic_script"
		}
	case "microsoft-windows-windows defender/operational":
		channel = "windefend"
	case "microsoft-windows-taskscheduler/operational":
		channel = "taskscheduler"
	case "microsoft-windows-wmi-activity/operational":
		channel = "wmi"
	}
	if channel == "" {
		return nil
	}
	if category == "" {
		return []string{"windows/" + channel}
	}
	return []string{"windows/" + channel, "windows/" + category}
}
