package scan

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"guardian/collector/cloud"
	"guardian/collector/host"
	"guardian/collector/middleware"
	"guardian/collector/shared"
	"guardian/model"
)

// BaselineFingerprints 从扫描结果提取稳定指纹集合（账号 / 持久化 / 内核模块 / eBPF / 监听端口 / Web 文件），用于基线 drift 对比。
// 跳过动态/研判类项（隐藏进程、反弹shell、研判、加固审计等），只留可稳定复现的状态。
func BaselineFingerprints(r *model.ScanResult) []string {
	set := map[string]bool{}
	windows := baselineHostOS(r) == "windows"
	for _, a := range r.Accounts {
		if windows {
			admin := false
			for group := range strings.SplitSeq(a.Groups, ",") {
				admin = admin || strings.EqualFold(strings.TrimSpace(group), "Administrators")
			}
			id := strings.ToUpper(a.SID)
			if id == "" {
				id = strconv.Itoa(a.UID)
			}
			set["ACCT|"+shared.BaselineField.Replace(strings.ToLower(a.Username))+"|"+shared.BaselineField.Replace(id)+"|admin="+strconv.FormatBool(admin)] = true
			continue
		}
		set["ACCT|"+a.Username+"|"+strconv.Itoa(a.UID)+"|"+a.Shell] = true
	}
	for _, name := range r.KernelModules {
		if name != "" {
			if windows {
				set["PERSIST|Windows 内核模块|"+shared.BaselineField.Replace(strings.ToLower(name))+"|"] = true
			} else {
				set["KMOD|"+shared.BaselineField.Replace(name)] = true
			}
		}
	}
	for _, fp := range r.EbpfInventory {
		if fp != "" && !windows {
			set[fp] = true
		}
	}
	for _, fp := range r.WebFileInventory {
		if fp != "" {
			set[fp] = true
		}
	}
	skip := map[string]bool{
		"隐藏进程": true, "反弹shell": true, "无文件进程(deleted)": true, "进程伪装": true,
		"correlation": true, "加固审计": true, "容器": true, "进程能力": true,
		middleware.PartWebTamper: true,
	}
	for _, p := range r.Persistence {
		if skip[p.Category] || p.Category == middleware.PartAudit && middleware.IsJavaDeploymentRecency(p.Name, p.Command) {
			continue
		}
		prefix := "PERSIST|" + p.Category + "|"
		if p.Category == cloud.PartIMDS && p.Location != "" {
			prefix += "endpoint=" + shared.BaselineField.Replace(p.Location) + "|"
		}
		if windows {
			if p.Location != "" && p.Category != cloud.PartIMDS {
				prefix += "location=" + shared.BaselineField.Replace(p.Location) + "|"
			}
			set[stableBaselineFingerprint(prefix+shared.BaselineField.Replace(p.Name)+"|"+shared.BaselineField.Replace(p.Command))] = true
		} else {
			set[stableBaselineFingerprint(prefix+p.Name+"|"+p.Command)] = true
		}
	}
	dynamicPorts := make(map[string]map[uint32]struct{})
	for _, c := range r.Connections {
		if strings.Contains(strings.ToUpper(c.Status), "LISTEN") {
			if name := strings.ToLower(strings.TrimSpace(c.ProcessName)); windows && windowsDynamicListener(c.LocalPort) && name != "" {
				if dynamicPorts[name] == nil {
					dynamicPorts[name] = make(map[uint32]struct{})
				}
				dynamicPorts[name][c.LocalPort] = struct{}{}
				continue
			}
			set["LISTEN|"+strconv.FormatUint(uint64(c.LocalPort), 10)] = true
		}
	}
	for name, ports := range dynamicPorts {
		prefix := "LISTEN|ephemeral|" + shared.BaselineField.Replace(name) + "#"
		for i := 1; i <= len(ports); i++ {
			set[prefix+strconv.Itoa(i)] = true
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func windowsDynamicListener(port uint32) bool {
	return port >= 49152 && port <= 65535
}

func stableFirewallBaseline(fingerprint string) string {
	const prefix = "PERSIST|防火墙规则|"
	firewall, ok := strings.CutPrefix(fingerprint, prefix)
	if !ok {
		return fingerprint
	}
	name, rule, ok := strings.Cut(firewall, "|")
	if !ok || !strings.Contains(rule, "counter") {
		return fingerprint
	}
	tokens := host.FirewallTokens(rule)
	stable := tokens[:0]
	changed := false
	for i := 0; i < len(tokens); i++ {
		token := tokens[i]
		stable = append(stable, token)
		if token == "counter" && i+4 < len(tokens) && tokens[i+1] == "packets" && tokens[i+3] == "bytes" {
			_, packetsErr := strconv.ParseUint(tokens[i+2], 10, 64)
			_, bytesErr := strconv.ParseUint(tokens[i+4], 10, 64)
			if packetsErr == nil && bytesErr == nil {
				i += 4
				changed = true
			}
		}
	}
	if !changed {
		return fingerprint
	}
	return prefix + name + "|" + strings.Join(stable, " ")
}

const ebpfPersistencePrefix = "PERSIST|eBPF|"
const imdsPersistencePrefix = "PERSIST|" + cloud.PartIMDS + "|"

func imdsFingerprintEndpoint(fp string) (string, bool) {
	rest, imds := strings.CutPrefix(fp, imdsPersistencePrefix)
	if !imds {
		return "", false
	}
	field, _, found := strings.Cut(rest, "|")
	if !found {
		return "", true
	}
	endpoint, found := strings.CutPrefix(field, "endpoint=")
	if !found {
		return "", true
	}
	return endpoint, true
}

var ebpfProgramFingerprint = regexp.MustCompile(`^PERSIST\|eBPF\|程序 [0-9]+\|id=[0-9]+ (type=\S+ name="(?:[^"\\]|\\.)*" tag="(?:[^"\\]|\\.)*"(?: uid=-?[0-9]+)?(?: gpl=(?:true|false))?)(?: pids=(?s:.*))?$`)

func stableBaselineFingerprint(fp string) string {
	if strings.HasPrefix(fp, ebpfPersistencePrefix) {
		if match := ebpfProgramFingerprint.FindStringSubmatch(fp); match != nil {
			return ebpfPersistencePrefix + "程序|" + match[1]
		}
	}
	return stableFirewallBaseline(fp)
}

func baselineFingerprintSet(lines []string) (ordered []string, set map[string]bool) {
	set = make(map[string]bool, len(lines))
	for _, line := range lines {
		if rest, ok := strings.CutPrefix(line, "PERSIST|"+middleware.PartAudit+"|"); ok {
			parts := strings.Split(rest, "|")
			if len(parts) >= 2 && middleware.IsJavaDeploymentRecency(parts[len(parts)-2], parts[len(parts)-1]) {
				continue
			}
		}
		fp := stableBaselineFingerprint(line)
		if fp != "" && !set[fp] {
			set[fp] = true
			ordered = append(ordered, fp)
		}
	}
	return ordered, set
}

// DiffBaseline 比较基线与当前指纹：返回新增(added)与消失(removed)项。
// 新增项尤其值得警惕——往往是入侵后多出来的账号/持久化/监听端口。
func DiffBaseline(old, cur []string) (added, removed []string) {
	old, om := baselineFingerprintSet(old)
	cur, cm := baselineFingerprintSet(cur)
	for _, s := range cur {
		if !om[s] {
			added = append(added, s)
		}
	}
	for _, s := range old {
		if !cm[s] {
			removed = append(removed, s)
		}
	}
	return
}
