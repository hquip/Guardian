package collector

import (
	"sort"
	"strconv"
	"strings"
)

// BaselineFingerprints 从扫描结果提取稳定指纹集合（账号 / 持久化 / 监听端口），用于基线 drift 对比。
// 跳过动态/研判类项（隐藏进程、反弹shell、研判、加固审计等），只留可稳定复现的状态。
func BaselineFingerprints(r *ScanResult) []string {
	set := map[string]bool{}
	for _, a := range r.Accounts {
		set["ACCT|"+a.Username+"|"+strconv.Itoa(a.UID)+"|"+a.Shell] = true
	}
	skip := map[string]bool{
		"隐藏进程": true, "反弹shell": true, "无文件进程(deleted)": true, "进程伪装": true,
		"correlation": true, "加固审计": true, "容器": true, "进程能力": true,
	}
	for _, p := range r.Persistence {
		if skip[p.Category] {
			continue
		}
		set[stableBaselineFingerprint("PERSIST|"+p.Category+"|"+p.Name+"|"+p.Command)] = true
	}
	for _, c := range r.Connections {
		if strings.Contains(strings.ToUpper(c.Status), "LISTEN") {
			set["LISTEN|"+strconv.FormatUint(uint64(c.LocalPort), 10)] = true
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func stableBaselineFingerprint(fingerprint string) string {
	const prefix = "PERSIST|防火墙规则|"
	firewall, ok := strings.CutPrefix(fingerprint, prefix)
	if !ok {
		return fingerprint
	}
	name, rule, ok := strings.Cut(firewall, "|")
	if !ok || !strings.Contains(rule, "counter") {
		return fingerprint
	}
	tokens := firewallTokens(rule)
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

// DiffBaseline 比较基线与当前指纹：返回新增(added)与消失(removed)项。
// 新增项尤其值得警惕——往往是入侵后多出来的账号/持久化/监听端口。
func DiffBaseline(old, cur []string) (added, removed []string) {
	om := map[string]bool{}
	for _, s := range old {
		if s != "" {
			om[stableBaselineFingerprint(s)] = true
		}
	}
	cm := map[string]bool{}
	for _, s := range cur {
		cm[s] = true
	}
	for _, s := range cur {
		if !om[s] {
			added = append(added, s)
		}
	}
	for _, s := range old {
		s = stableBaselineFingerprint(s)
		if s != "" && !cm[s] {
			removed = append(removed, s)
			cm[s] = true
		}
	}
	return
}
