package collector

import (
	"encoding/json"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const (
	kernelBaselinePart    = "内核模块基线"
	serverForensicsPart   = "服务端取证补全"
	baselineReadHeader    = "# GUARDIAN_READ|"
	baselineUnreadHeader  = "# GUARDIAN_UNREAD|"
	baselineMissingHeader = "# GUARDIAN_MISSING_DEP|"
	baselineProbeHeader   = "# GUARDIAN_ENABLED_PROBE|"
	baselineNonLinux      = "# GUARDIAN_LINUX_INVENTORIES_NOT_APPLICABLE"
)

var baselineInventories = [...]struct {
	prefix, sourcePart, timeoutPart string
	sources                         []string
	absenceIsEmpty                  bool
}{
	{"KMOD", kernelBaselinePart, kernelBaselinePart, []string{"/proc/modules"}, false},
	{"EBPF", "eBPF", serverForensicsPart, []string{"bpftool -j prog show", "bpftool prog show"}, true},
	{"EBPF_PIN", "eBPF", serverForensicsPart, []string{"/sys/fs/bpf"}, true},
}

var baselineDimensions = [...]struct{ prefix, dimension string }{
	{"ACCT", DimAccounts},
	{"PERSIST", DimPersistence},
	{"LISTEN", DimNetwork},
}

type BaselineInventoryIssue struct {
	State  string `json:"state,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type BaselineSnapshot struct {
	Fingerprints  []string
	enabledProbes []string
	unread        map[string]BaselineInventoryIssue
	missingDeps   map[[3]string]bool
	nonLinux      bool
}

func (b BaselineSnapshot) WasMissingDependency(source SourceStatus) bool {
	return b.missingDeps[[3]string{source.Dimension, source.Part, source.Source}]
}

func CaptureBaseline(r *ScanResult) BaselineSnapshot {
	hostOS := r.Host.OS
	if hostOS == "" {
		hostOS = runtime.GOOS
	}
	b := BaselineSnapshot{unread: make(map[string]BaselineInventoryIssue), nonLinux: hostOS != "linux", enabledProbes: slices.Clone(r.EnabledProbes)}
	b.missingDeps = make(map[[3]string]bool)
	for _, source := range r.Sources {
		if source.Status == SourceMissingDep {
			b.missingDeps[[3]string{source.Dimension, source.Part, source.Source}] = true
		}
		if source.Dimension == DimPersistence && source.Part == partCloudIMDS && source.Incomplete() {
			if issue := b.unread[cloudIMDSFlag]; issue.State == "" || issue.State == string(SourceMissingDep) {
				b.unread[cloudIMDSFlag] = BaselineInventoryIssue{string(source.Status), source.Source + "：" + source.Detail}
			}
		}
	}
	for _, timeout := range r.Timeouts {
		if timeout.Dimension == DimPersistence && timeout.Part == partCloudIMDS {
			b.unread[cloudIMDSFlag] = BaselineInventoryIssue{"未采集", "云元数据采集片段超时或中止，结果未返回"}
		}
	}
	for _, inv := range baselineDimensions {
		if issue := baselineDimensionIssue(r, hostOS, inv.dimension); issue.State != "" {
			b.unread[inv.prefix] = issue
		}
	}
	for _, inv := range baselineInventories {
		if b.nonLinux {
			break
		}
		issue := BaselineInventoryIssue{"未采集", "未记录此清单的采集状态"}
		for _, src := range r.Sources {
			if src.Dimension != DimPersistence || src.Part != inv.sourcePart {
				continue
			}
			for _, source := range inv.sources {
				if src.Source != source {
					continue
				}
				if src.Status == SourceRead || (src.Status == SourceNotFound && inv.absenceIsEmpty) {
					issue = BaselineInventoryIssue{}
				} else if src.Status != "" {
					issue = BaselineInventoryIssue{string(src.Status), src.Detail}
				}
			}
		}
		for _, timeout := range r.Timeouts {
			if timeout.Dimension == DimPersistence && timeout.Part == inv.timeoutPart {
				issue = BaselineInventoryIssue{"未采集", "采集片段超时，结果未返回"}
				if timeout.Aborted {
					issue.Detail = "采集片段已中断，结果未返回"
				}
				break
			}
		}
		if issue.State != "" {
			b.unread[inv.prefix] = issue
		}
	}
	blocked := b.unread
	if b.unread["PERSIST"].State == string(SourceMissingDep) {
		blocked = make(map[string]BaselineInventoryIssue, len(b.unread))
		for prefix, issue := range b.unread {
			if prefix != "PERSIST" {
				blocked[prefix] = issue
			}
		}
	}
	b.Fingerprints = baselineComparable(BaselineFingerprints(r), blocked)
	return b
}

func baselineDimensionIssue(r *ScanResult, hostOS, dim string) BaselineInventoryIssue {
	for _, timeout := range r.Timeouts {
		if timeout.Dimension == dim && timeout.Part != kernelBaselinePart && timeout.Part != partCloudIMDS {
			if timeout.Aborted {
				return BaselineInventoryIssue{"未采集", "采集片段已中断，结果未返回"}
			}
			return BaselineInventoryIssue{"未采集", "采集片段超时，结果未返回"}
		}
	}
	executed := false
	for _, coverage := range r.Coverage {
		if coverage.Dimension == dim {
			if !coverage.Ran() && coverage.Status != coverageTimeout {
				return BaselineInventoryIssue{coverage.Status, coverage.Note}
			}
			executed = coverage.Ran() || coverage.Status == coverageTimeout
			break
		}
	}
	required := ""
	switch dim {
	case DimAccounts:
		if hostOS == "linux" {
			required = "/etc/passwd"
		} else if hostOS == "windows" {
			required = "Get-LocalUser"
		}
	case DimNetwork:
		required = "网络连接表"
	}
	readRequired := false
	var missing BaselineInventoryIssue
	for _, src := range r.Sources {
		if src.Dimension != dim || (dim == DimPersistence && (src.Part == kernelBaselinePart || src.Part == "eBPF" || src.Part == partCloudIMDS)) {
			continue
		}
		if src.Status == SourceMissingDep && missing.State == "" {
			missing = BaselineInventoryIssue{string(src.Status), src.Source + "：" + src.Detail}
		}
		if (src.Incomplete() && src.Status != SourceMissingDep) || (required != "" && src.Source == required && src.Status == SourceNotFound) {
			return BaselineInventoryIssue{string(src.Status), src.Source + "：" + src.Detail}
		}
		if src.Source == required && src.Status == SourceRead {
			readRequired = true
		}
	}
	if missing.State != "" {
		return missing
	}
	if required != "" && readRequired || required == "" && executed {
		return BaselineInventoryIssue{}
	}
	return BaselineInventoryIssue{"未采集", "未记录此清单的采集状态"}
}

func (b BaselineSnapshot) Lines() []string {
	lines := make([]string, 0, len(baselineInventories)+len(baselineDimensions)+len(b.Fingerprints))
	if b.nonLinux {
		lines = append(lines, baselineNonLinux)
	}
	for _, inv := range baselineDimensions {
		lines = b.appendInventoryLine(lines, inv.prefix)
	}
	for _, inv := range baselineInventories {
		if !b.nonLinux {
			lines = b.appendInventoryLine(lines, inv.prefix)
		}
	}
	if _, ok := b.unread[cloudIMDSFlag]; ok {
		lines = b.appendInventoryLine(lines, cloudIMDSFlag)
	}
	for _, probe := range b.enabledProbes {
		lines = append(lines, baselineProbeHeader+probe)
	}
	start := len(lines)
	for source := range b.missingDeps {
		value, _ := json.Marshal(source)
		lines = append(lines, baselineMissingHeader+string(value))
	}
	sort.Strings(lines[start:])
	return append(lines, b.Fingerprints...)
}

func (b BaselineSnapshot) appendInventoryLine(lines []string, prefix string) []string {
	if issue, ok := b.unread[prefix]; ok {
		return append(lines, baselineUnreadHeader+prefix+"|"+issue.State+"|"+strconv.Quote(issue.Detail))
	}
	return append(lines, baselineReadHeader+prefix)
}

func ParseBaseline(data string) BaselineSnapshot {
	b := BaselineSnapshot{unread: make(map[string]BaselineInventoryIssue), missingDeps: make(map[[3]string]bool)}
	read := make(map[string]bool)
	for _, line := range strings.Split(strings.TrimSpace(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		switch {
		case line == baselineNonLinux:
			b.nonLinux = true
		case strings.HasPrefix(line, baselineReadHeader):
			read[strings.TrimPrefix(line, baselineReadHeader)] = true
		case strings.HasPrefix(line, baselineUnreadHeader):
			fields := strings.SplitN(strings.TrimPrefix(line, baselineUnreadHeader), "|", 3)
			if len(fields) == 3 && fields[1] != "" {
				detail, err := strconv.Unquote(fields[2])
				if err != nil {
					detail = fields[2]
				}
				b.unread[fields[0]] = BaselineInventoryIssue{fields[1], detail}
			}
		case strings.HasPrefix(line, baselineMissingHeader):
			var fields []string
			if json.Unmarshal([]byte(strings.TrimPrefix(line, baselineMissingHeader)), &fields) == nil && len(fields) == 3 {
				b.missingDeps[[3]string{fields[0], fields[1], fields[2]}] = true
			}
		case strings.HasPrefix(line, baselineProbeHeader):
			probe := strings.TrimPrefix(line, baselineProbeHeader)
			if (probe == cloudIMDSFlag || probe == k8sAPIFlag) && !slices.Contains(b.enabledProbes, probe) {
				b.enabledProbes = append(b.enabledProbes, probe)
			}
		case line != "" && !strings.HasPrefix(line, "#"):
			b.Fingerprints = append(b.Fingerprints, line)
		}
	}
	markUnknown := func(prefix string) {
		if _, ok := b.unread[prefix]; !ok && !read[prefix] {
			b.unread[prefix] = BaselineInventoryIssue{"未知", "基线文件未记录此清单的读取状态，请重新采集可信基线"}
		}
	}
	for _, inv := range baselineDimensions {
		markUnknown(inv.prefix)
	}
	for _, inv := range baselineInventories {
		if !b.nonLinux {
			markUnknown(inv.prefix)
		}
	}
	return b
}

type BaselineInventoryGap struct {
	Prefix   string                 `json:"prefix"`
	Baseline BaselineInventoryIssue `json:"baseline"`
	Current  BaselineInventoryIssue `json:"current"`
}

type BaselineComparison struct {
	Added, Removed []string
	Uncompared     []BaselineInventoryGap
}

func (b BaselineSnapshot) UnreadInventories() []BaselineInventoryGap {
	var out []BaselineInventoryGap
	for _, inv := range baselineDimensions {
		if issue, ok := b.unread[inv.prefix]; ok {
			out = append(out, BaselineInventoryGap{Prefix: inv.prefix, Baseline: issue})
		}
	}
	for _, inv := range baselineInventories {
		if issue, ok := b.unread[inv.prefix]; ok && !b.nonLinux {
			out = append(out, BaselineInventoryGap{Prefix: inv.prefix, Baseline: issue})
		}
	}
	if issue, ok := b.unread[cloudIMDSFlag]; ok {
		out = append(out, BaselineInventoryGap{Prefix: cloudIMDSFlag, Baseline: issue})
	}
	return out
}

func CompareBaselines(saved, current BaselineSnapshot) BaselineComparison {
	var result BaselineComparison
	blocked := make(map[string]BaselineInventoryIssue)
	addGap := func(prefix string, old, now BaselineInventoryIssue) {
		if old.State != "" || now.State != "" {
			result.Uncompared = append(result.Uncompared, BaselineInventoryGap{prefix, old, now})
			if prefix != "PERSIST" || old.State != string(SourceMissingDep) || now.State != string(SourceMissingDep) {
				blocked[prefix] = BaselineInventoryIssue{}
			}
		}
	}
	for _, inv := range baselineDimensions {
		addGap(inv.prefix, saved.unread[inv.prefix], current.unread[inv.prefix])
	}
	for _, probe := range []string{cloudIMDSFlag, k8sAPIFlag} {
		old, now := saved.unread[probe], current.unread[probe]
		if slices.Contains(saved.enabledProbes, probe) && !slices.Contains(current.enabledProbes, probe) {
			now = BaselineInventoryIssue{State: "未启用", Detail: "基线启用了此检查；请使用 " + probe + " 重新扫描"}
		}
		addGap(probe, old, now)
	}
	for _, inv := range baselineInventories {
		if saved.nonLinux && current.nonLinux {
			break
		}
		old, now := saved.unread[inv.prefix], current.unread[inv.prefix]
		if saved.nonLinux {
			old = BaselineInventoryIssue{State: "不适用", Detail: "此清单仅适用于 Linux"}
		}
		if current.nonLinux {
			now = BaselineInventoryIssue{State: "不适用", Detail: "此清单仅适用于 Linux"}
		}
		addGap(inv.prefix, old, now)
	}
	result.Added, result.Removed = DiffBaseline(baselineComparable(saved.Fingerprints, blocked), baselineComparable(current.Fingerprints, blocked))
	return result
}

func baselineComparable(fingerprints []string, blocked map[string]BaselineInventoryIssue) []string {
	if len(blocked) == 0 {
		return fingerprints
	}
	out := make([]string, 0, len(fingerprints))
	_, programsBlocked := blocked["EBPF"]
	_, pinsBlocked := blocked["EBPF_PIN"]
	_, imdsBlocked := blocked[cloudIMDSFlag]
	for _, fp := range fingerprints {
		if (programsBlocked || pinsBlocked) && strings.HasPrefix(fp, ebpfPersistencePrefix) {
			continue
		}
		if imdsBlocked && strings.HasPrefix(fp, "PERSIST|"+partCloudIMDS+"|") {
			continue
		}
		prefix, _, _ := strings.Cut(fp, "|")
		if _, skip := blocked[prefix]; !skip {
			out = append(out, fp)
		}
	}
	return out
}
