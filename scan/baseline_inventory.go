package scan

import (
	"encoding/json"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"

	"guardian/collector/cloud"
	"guardian/collector/host"
	"guardian/collector/middleware"
	"guardian/collector/shared"
	"guardian/model"
)

const (
	serverForensicsPart   = "服务端取证补全"
	baselineReadHeader    = "# GUARDIAN_READ|"
	baselineUnreadHeader  = "# GUARDIAN_UNREAD|"
	baselineMissingHeader = "# GUARDIAN_MISSING_DEP|"
	baselineProbeHeader   = "# GUARDIAN_ENABLED_PROBE|"
	baselineNonLinux      = "# GUARDIAN_LINUX_INVENTORIES_NOT_APPLICABLE"
	baselineWebshell      = "PERSIST " + middleware.WebshellCategory
	webFileBaselinePrefix = "WEBFILE"
	webFileScopePrefix    = webFileBaselinePrefix + " "
	baselineWindows       = "# GUARDIAN_WINDOWS"
)

var baselineInventories = [...]struct {
	prefix, sourcePart, timeoutPart string
	sources                         []string
	absenceIsEmpty                  bool
}{
	{"KMOD", host.KernelBaselinePart, host.KernelBaselinePart, []string{"/proc/modules"}, false},
	{"EBPF", "eBPF", serverForensicsPart, []string{"bpftool -j prog show", "bpftool prog show"}, true},
	{"EBPF_PIN", "eBPF", serverForensicsPart, []string{"/sys/fs/bpf"}, true},
}

var baselineDimensions = [...]struct{ prefix, dimension string }{
	{"ACCT", model.DimAccounts},
	{"PERSIST", model.DimPersistence},
	{"LISTEN", model.DimNetwork},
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
	webFiles      bool
	windows       bool
}

func (b BaselineSnapshot) WasMissingDependency(source model.SourceStatus) bool {
	return b.missingDeps[[3]string{source.Dimension, source.Part, source.Source}]
}

func baselineHostOS(r *model.ScanResult) string {
	if hostOS := strings.ToLower(strings.TrimSpace(r.Host.OS)); hostOS != "" {
		return hostOS
	}
	return runtime.GOOS
}

func CaptureBaseline(r *model.ScanResult) BaselineSnapshot {
	hostOS := baselineHostOS(r)
	b := BaselineSnapshot{unread: make(map[string]BaselineInventoryIssue), nonLinux: hostOS != "linux", windows: hostOS == "windows", enabledProbes: slices.Clone(r.EnabledProbes)}
	b.missingDeps = make(map[[3]string]bool)
	b.webFiles = len(r.WebFileInventory) != 0
	webRead := b.webFiles
	var webIssue BaselineInventoryIssue
	for _, source := range r.Sources {
		if source.Status == model.SourceMissingDep {
			b.missingDeps[[3]string{source.Dimension, source.Part, source.Source}] = true
		}
		if source.Dimension == model.DimPersistence && source.Part == cloud.PartIMDS && source.Incomplete() {
			key := imdsEndpointKey(shared.BaselineField.Replace(source.Source))
			b.unread[key] = BaselineInventoryIssue{string(source.Status), source.Source + "：" + source.Detail}
		}
		if _, exists := b.unread[baselineWebshell]; !exists && source.Dimension == model.DimPersistence &&
			source.Part == middleware.PartWebshell && source.Incomplete() {
			b.unread[baselineWebshell] = BaselineInventoryIssue{string(source.Status), source.Source + "：" + source.Detail}
		}
		if source.Dimension == model.DimPersistence && source.Part == middleware.PartWebTamper {
			b.webFiles = true
			webRead = webRead || source.Status == model.SourceRead
			if source.Incomplete() {
				issue := BaselineInventoryIssue{string(source.Status), source.Source + "：" + source.Detail}
				if webIssue.State == "" {
					webIssue = issue
				}
				if filepath.IsAbs(source.Source) {
					b.unread[webScopeKey(shared.BaselineField.Replace(source.Source))] = issue
				} else {
					b.unread[webFileScopePrefix+shared.BaselineField.Replace(source.Source)] = issue
				}
			}
		}
	}
	if !webRead && webIssue.State != "" {
		b.unread[webFileBaselinePrefix] = webIssue
	}
	for _, timeout := range r.Timeouts {
		if timeout.Dimension == model.DimPersistence && timeout.Part == cloud.PartIMDS {
			b.unread[cloudIMDSFlag] = BaselineInventoryIssue{"未采集", "云元数据采集片段超时或中止，结果未返回"}
		}
		if timeout.Dimension == model.DimPersistence && timeout.Part == middleware.PartWebshell {
			b.unread[baselineWebshell] = baselineTimeoutIssue(timeout)
		}
		if timeout.Dimension == model.DimPersistence && timeout.Part == middleware.PartWebTamper {
			b.webFiles = true
			b.unread[webFileBaselinePrefix] = BaselineInventoryIssue{"未采集", "网页篡改采集片段超时或中止，结果未返回"}
		}
	}
	if b.unread[webFileBaselinePrefix].State != "" {
		for _, key := range b.webGapKeys() {
			delete(b.unread, key)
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
			if src.Dimension != model.DimPersistence || src.Part != inv.sourcePart {
				continue
			}
			for _, source := range inv.sources {
				if src.Source != source {
					continue
				}
				if src.Status == model.SourceRead || (src.Status == model.SourceNotFound && inv.absenceIsEmpty) {
					issue = BaselineInventoryIssue{}
				} else if src.Status != "" {
					issue = BaselineInventoryIssue{string(src.Status), src.Detail}
				}
			}
		}
		for _, timeout := range r.Timeouts {
			if timeout.Dimension == model.DimPersistence && timeout.Part == inv.timeoutPart {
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
	persistState := b.unread["PERSIST"].State
	if persistState == string(model.SourceMissingDep) || b.windows && persistState == string(model.SourceNoPermission) {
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

func baselineTimeoutIssue(timeout model.TimedOutPart) BaselineInventoryIssue {
	if timeout.Aborted {
		return BaselineInventoryIssue{"未采集", "采集片段已中断，结果未返回"}
	}
	return BaselineInventoryIssue{"未采集", "采集片段超时，结果未返回"}
}

func baselineDimensionIssue(r *model.ScanResult, hostOS, dim string) BaselineInventoryIssue {
	for _, timeout := range r.Timeouts {
		if timeout.Dimension == dim && timeout.Part != host.KernelBaselinePart && timeout.Part != cloud.PartIMDS && timeout.Part != middleware.PartWebTamper &&
			(dim != model.DimPersistence || timeout.Part != middleware.PartWebshell) {
			return baselineTimeoutIssue(timeout)
		}
	}
	executed := false
	for _, coverage := range r.Coverage {
		if coverage.Dimension == dim {
			executed = coverage.Ran() || coverage.Status == model.CoverageTimeout || coverage.Status == model.CoveragePartial
			if !executed {
				return BaselineInventoryIssue{coverage.Status, coverage.Note}
			}
			break
		}
	}
	required := ""
	switch dim {
	case model.DimAccounts:
		if hostOS == "linux" {
			required = "/etc/passwd"
		} else if hostOS == "windows" {
			required = "Get-LocalUser"
		}
	case model.DimNetwork:
		required = "网络连接表"
	}
	readRequired := false
	var missing BaselineInventoryIssue
	for _, src := range r.Sources {
		if src.Dimension != dim || (dim == model.DimPersistence && (src.Part == host.KernelBaselinePart || src.Part == "eBPF" ||
			src.Part == cloud.PartIMDS || src.Part == middleware.PartWebshell || src.Part == middleware.PartWebTamper)) {
			continue
		}
		if src.Status == model.SourceMissingDep && missing.State == "" {
			missing = BaselineInventoryIssue{string(src.Status), src.Source + "：" + src.Detail}
		}
		if (src.Incomplete() && src.Status != model.SourceMissingDep) || (required != "" && src.Source == required && src.Status == model.SourceNotFound) {
			return BaselineInventoryIssue{string(src.Status), src.Source + "：" + src.Detail}
		}
		if src.Source == required && src.Status == model.SourceRead {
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
	if b.windows {
		lines = append(lines, baselineWindows)
	}
	for _, inv := range baselineDimensions {
		lines = b.appendInventoryLine(lines, inv.prefix)
	}
	if _, ok := b.unread[baselineWebshell]; ok {
		lines = b.appendInventoryLine(lines, baselineWebshell)
	}
	if b.webFiles {
		lines = b.appendInventoryLine(lines, webFileBaselinePrefix)
		for _, key := range b.webGapKeys() {
			lines = b.appendInventoryLine(lines, key)
		}
	}
	for _, inv := range baselineInventories {
		if !b.nonLinux {
			lines = b.appendInventoryLine(lines, inv.prefix)
		}
	}
	for _, key := range b.imdsGapKeys() {
		lines = b.appendInventoryLine(lines, key)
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
		case line == baselineWindows:
			b.windows = true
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
	b.webFiles = read[webFileBaselinePrefix] || b.unread[webFileBaselinePrefix].State != ""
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

func imdsEndpointKey(endpoint string) string {
	if endpoint == "" {
		return cloudIMDSFlag
	}
	return cloudIMDSFlag + " " + endpoint
}

func webScopeKey(path string) string {
	return webFileScopePrefix + shared.PathKey(path)
}

func (b BaselineSnapshot) webGapKeys() []string {
	var keys []string
	for key := range b.unread {
		if strings.HasPrefix(key, webFileScopePrefix) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

func webFingerprintPath(fingerprint string) (string, bool) {
	rest, ok := strings.CutPrefix(fingerprint, webFileBaselinePrefix+"|")
	if !ok {
		return "", false
	}
	path, _, ok := strings.Cut(rest, "|")
	return path, ok && path != ""
}

func excludeUnobservedWebDrift(drift []string, other BaselineSnapshot) []string {
	if len(other.webGapKeys()) == 0 {
		return drift
	}
	read := make(map[string]bool)
	for _, fingerprint := range other.Fingerprints {
		if path, ok := webFingerprintPath(fingerprint); ok {
			read[shared.PathKey(path)] = true
		}
	}
	return slices.DeleteFunc(drift, func(fp string) bool {
		path, ok := webFingerprintPath(fp)
		if !ok || read[shared.PathKey(path)] {
			return false
		}
		for {
			if _, unread := other.unread[webScopeKey(path)]; unread {
				return true
			}
			parent := filepath.Dir(path)
			if parent == path {
				return false
			}
			path = parent
		}
	})
}

func (b BaselineSnapshot) imdsGapKeys() []string {
	var keys []string
	for key := range b.unread {
		if key == cloudIMDSFlag || strings.HasPrefix(key, cloudIMDSFlag+" ") {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

func imdsCoverageIssue(b BaselineSnapshot) BaselineInventoryIssue {
	if issue, ok := b.unread[cloudIMDSFlag]; ok {
		return issue
	}
	for _, fp := range b.Fingerprints {
		if endpoint, imds := imdsFingerprintEndpoint(fp); imds && endpoint == "" {
			return BaselineInventoryIssue{"未知", "基线指纹未记录云元数据端点，请重新采集基线"}
		}
	}
	return BaselineInventoryIssue{}
}

func (b BaselineSnapshot) UnreadInventories() []BaselineInventoryGap {
	var out []BaselineInventoryGap
	for _, inv := range baselineDimensions {
		if issue, ok := b.unread[inv.prefix]; ok {
			out = append(out, BaselineInventoryGap{Prefix: inv.prefix, Baseline: issue})
		}
	}
	if issue, ok := b.unread[baselineWebshell]; ok {
		out = append(out, BaselineInventoryGap{Prefix: baselineWebshell, Baseline: issue})
	}
	if issue, ok := b.unread[webFileBaselinePrefix]; ok {
		out = append(out, BaselineInventoryGap{Prefix: webFileBaselinePrefix, Baseline: issue})
	}
	for _, key := range b.webGapKeys() {
		out = append(out, BaselineInventoryGap{Prefix: key, Baseline: b.unread[key]})
	}
	for _, inv := range baselineInventories {
		if issue, ok := b.unread[inv.prefix]; ok && !b.nonLinux {
			out = append(out, BaselineInventoryGap{Prefix: inv.prefix, Baseline: issue})
		}
	}
	for _, key := range b.imdsGapKeys() {
		out = append(out, BaselineInventoryGap{Prefix: key, Baseline: b.unread[key]})
	}
	return out
}

func CompareBaselines(saved, current BaselineSnapshot) BaselineComparison {
	var result BaselineComparison
	blocked := make(map[string]BaselineInventoryIssue)
	partialWindows := false
	addGap := func(prefix string, old, now BaselineInventoryIssue) {
		if old.State != "" || now.State != "" {
			result.Uncompared = append(result.Uncompared, BaselineInventoryGap{prefix, old, now})
			if prefix == "PERSIST" && current.windows && (saved.windows || saved.nonLinux && old.State == "") &&
				(old.State == "" || old.State == string(model.SourceNoPermission)) &&
				(now.State == "" || now.State == string(model.SourceNoPermission)) {
				partialWindows = now.State != ""
				return
			}
			if prefix != "PERSIST" || old.State != string(model.SourceMissingDep) || now.State != string(model.SourceMissingDep) {
				blocked[prefix] = BaselineInventoryIssue{}
			}
		}
	}
	for _, inv := range baselineDimensions {
		addGap(inv.prefix, saved.unread[inv.prefix], current.unread[inv.prefix])
	}
	addGap(baselineWebshell, saved.unread[baselineWebshell], current.unread[baselineWebshell])
	if saved.webFiles || current.webFiles {
		issue := func(b BaselineSnapshot) BaselineInventoryIssue {
			if !b.webFiles {
				return BaselineInventoryIssue{"未知", "未记录 Web 文件清单，请重新采集可信基线"}
			}
			return b.unread[webFileBaselinePrefix]
		}
		addGap(webFileBaselinePrefix, issue(saved), issue(current))
		keys := append(saved.webGapKeys(), current.webGapKeys()...)
		sort.Strings(keys)
		for _, key := range slices.Compact(keys) {
			addGap(key, saved.unread[key], current.unread[key])
		}
	}
	for _, probe := range []string{cloudIMDSFlag, k8sAPIFlag} {
		old, now := saved.unread[probe], current.unread[probe]
		if probe == cloudIMDSFlag {
			old, now = imdsCoverageIssue(saved), imdsCoverageIssue(current)
		}
		if slices.Contains(saved.enabledProbes, probe) && !slices.Contains(current.enabledProbes, probe) {
			now = BaselineInventoryIssue{State: "未启用", Detail: "基线启用了此检查；请使用 " + probe + " 重新扫描"}
		}
		addGap(probe, old, now)
	}
	keys := append(saved.imdsGapKeys(), current.imdsGapKeys()...)
	sort.Strings(keys)
	for _, key := range slices.Compact(keys) {
		if key != cloudIMDSFlag {
			addGap(key, saved.unread[key], current.unread[key])
		}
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
	result.Added = excludeUnobservedWebDrift(result.Added, saved)
	result.Removed = excludeUnobservedWebDrift(result.Removed, current)
	if partialWindows {
		result.Removed = slices.DeleteFunc(result.Removed, func(fp string) bool { return strings.HasPrefix(fp, "PERSIST|") })
	}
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
	_, webshellBlocked := blocked[baselineWebshell]
	for _, fp := range fingerprints {
		if webshellBlocked && strings.HasPrefix(fp, "PERSIST|"+middleware.WebshellCategory+"|") {
			continue
		}
		if (programsBlocked || pinsBlocked) && strings.HasPrefix(fp, ebpfPersistencePrefix) {
			continue
		}
		if endpoint, imds := imdsFingerprintEndpoint(fp); imds {
			if _, endpointBlocked := blocked[imdsEndpointKey(endpoint)]; imdsBlocked || endpointBlocked {
				continue
			}
		}
		prefix, _, _ := strings.Cut(fp, "|")
		if _, skip := blocked[prefix]; !skip {
			out = append(out, fp)
		}
	}
	return out
}
