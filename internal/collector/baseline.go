package collector

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// BaselineFingerprints 从扫描结果提取稳定指纹集合（账号 / 持久化 / 内核模块 / eBPF / 监听端口），用于基线 drift 对比。
// 跳过动态/研判类项（隐藏进程、反弹shell、研判、加固审计等），只留可稳定复现的状态。
func BaselineFingerprints(r *ScanResult) []string {
	set := map[string]bool{}
	for _, a := range r.Accounts {
		set["ACCT|"+a.Username+"|"+strconv.Itoa(a.UID)+"|"+a.Shell] = true
	}
	for _, name := range r.KernelModules {
		if name != "" {
			set["KMOD|"+baselineField.Replace(name)] = true
		}
	}
	skip := map[string]bool{
		"隐藏进程": true, "反弹shell": true, "无文件进程(deleted)": true, "进程伪装": true,
		"correlation": true, "加固审计": true, "容器": true,
	}
	for _, p := range r.Persistence {
		if skip[p.Category] {
			continue
		}
		if p.Category == "eBPF" {
			if fp := ebpfBaselineFingerprint(p); fp != "" {
				set[fp] = true
			}
			continue
		}
		set["PERSIST|"+p.Category+"|"+p.Name+"|"+p.Command] = true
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

var baselineField = strings.NewReplacer("%", "%25", "|", "%7C", "\r", "%0D", "\n", "%0A")

func ebpfBaselineFingerprint(item PersistenceItem) string {
	if item.Name == "pinned 对象" {
		if item.Location == "" {
			return ""
		}
		return "EBPF_PIN|" + baselineField.Replace(item.Location)
	}
	var id int
	var kind, name, tag string
	if n, err := fmt.Sscanf(item.Command, "id=%d type=%s name=%q tag=%q", &id, &kind, &name, &tag); err != nil || n != 4 || id <= 0 {
		return ""
	}
	return "EBPF|" + baselineField.Replace(kind) + "|" + baselineField.Replace(name) + "|" + baselineField.Replace(tag)
}

// DiffBaseline 比较基线与当前指纹：返回新增(added)与消失(removed)项。
// 新增项尤其值得警惕——往往是入侵后多出来的账号/持久化/监听端口。
func DiffBaseline(old, cur []string) (added, removed []string) {
	om := map[string]bool{}
	for _, s := range old {
		if s != "" {
			om[s] = true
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
		if s != "" && !cm[s] {
			removed = append(removed, s)
		}
	}
	return
}
