package memshell

import (
	"bytes"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"guardian/collector/shared"
	"guardian/model"
)

var yaraMemOn atomic.Bool

// SetYaraMem 开关 YARA 扫内存（opt-in -yara-mem）。默认关：逐进程读内存开销大，仅在需要时启用。
func SetYaraMem(on bool) { yaraMemOn.Store(on) }

// memYaraRuleOK 仅允许「二进制家族」规则在内存里匹配：排除 webshell/obfuscation/download-exec/
// reverseshell 等文本型家族（其字符串如 eval(、/dev/tcp 在正常进程内存里也常见，会误报）。
func memYaraRuleOK(r ScanRule) bool {
	switch strings.ToLower(r.Family) {
	case "webshell", "obfuscation", "download-exec", "reverseshell":
		return false
	}
	return r.Threshold >= 1 && (len(r.Strings) > 0 || len(r.Hexes) > 0)
}

// ruleMemAcc 跨内存块累加每条规则命中的模式集合，扫完按阈值判定（规则要求 N 个模式同时出现）。
type ruleMemAcc struct {
	rules []ScanRule
	hit   []map[string]bool
}

func newRuleMemAcc(rules []ScanRule) *ruleMemAcc {
	a := &ruleMemAcc{rules: rules, hit: make([]map[string]bool, len(rules))}
	for i := range a.hit {
		a.hit[i] = map[string]bool{}
	}
	return a
}

func (a *ruleMemAcc) feed(buf []byte) {
	if len(buf) == 0 {
		return
	}
	low := bytes.ToLower(buf)
	for i, r := range a.rules {
		for _, s := range r.Strings {
			if s != "" && bytes.Contains(low, []byte(s)) {
				a.hit[i][s] = true
			}
		}
		for _, h := range r.Hexes {
			if bytes.Contains(buf, h) {
				a.hit[i]["hex:"+string(h)] = true
			}
		}
	}
}

type ruleMemResult struct{ Rule, Family, Matched string }

func (a *ruleMemAcc) results() []ruleMemResult {
	var out []ruleMemResult
	for i, r := range a.rules {
		if len(a.hit[i]) >= r.Threshold {
			ms := make([]string, 0, len(a.hit[i]))
			for k := range a.hit[i] {
				ms = append(ms, k)
			}
			out = append(out, ruleMemResult{Rule: r.Name, Family: r.Family, Matched: strings.Join(ms, ", ")})
		}
	}
	return out
}

// CollectMemRuleHits 在各进程内存上跑「二进制家族」规则（CobaltStrike/Mimikatz/Meterpreter 等），
// 命中即上报为规则命中（路径标注为「内存:进程(pid)」）。opt-in（-yara-mem），与 meminject(结构)
// 互补：抓只在内存里、磁盘无落地的载荷。排除 IDE/开发工具进程降误报。
func CollectMemRuleHits(procs []model.ProcessInfo, rules []ScanRule) []model.RuleHitItem {
	if !yaraMemOn.Load() {
		return nil
	}
	var fams []ScanRule
	for _, r := range rules {
		if memYaraRuleOK(r) {
			fams = append(fams, r)
		}
	}
	if len(fams) == 0 {
		return nil
	}
	const workers = 4
	selfPID := int32(os.Getpid())
	results := make([][]ruleMemResult, len(procs))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i := range procs {
		// 排除：系统进程、扫描器自身、guardian、IDE/开发工具——它们内存里常驻规则文本/源码会自匹配。
		if procs[i].PID <= 4 || procs[i].PID == selfPID ||
			strings.Contains(strings.ToLower(procs[i].Name), "guardian") || isDevToolPath(procs[i].Exe) {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, pid int32) {
			defer wg.Done()
			defer func() { <-sem }()
			acc := newRuleMemAcc(fams)
			feedProcMem(pid, acc)
			results[idx] = acc.results()
		}(i, procs[i].PID)
	}
	wg.Wait()

	var out []model.RuleHitItem
	for i := range procs {
		for _, r := range results[i] {
			var ra shared.RiskAccumulator
			fam := ""
			if r.Family != "" {
				fam = "（家族 " + r.Family + "）"
			}
			ra.Add(75, "进程内存命中规则 ["+r.Rule+"]"+fam+"："+r.Matched+"（磁盘可能无落地）")
			it := model.RuleHitItem{
				Rule:    r.Rule,
				Family:  r.Family,
				Path:    "内存:" + procs[i].Name + "(pid " + shared.Itoa(int(procs[i].PID)) + ")",
				Matched: r.Matched,
			}
			it.RiskLevel, it.RiskScore, it.RiskReasons = ra.Result()
			out = append(out, it)
		}
	}
	return out
}
