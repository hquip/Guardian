package memshell

import (
	"bytes"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"guardian/collector/shared"
	"guardian/model"
	"guardian/rules"
)

var yaraMemOn atomic.Bool

// SetYaraMem 开关 YARA 扫内存（opt-in -yara-mem）。默认关：逐进程读内存开销大，仅在需要时启用。
func SetYaraMem(on bool) { yaraMemOn.Store(on) }

// memYaraRuleOK 仅允许「二进制家族」规则在内存里匹配：排除 webshell/obfuscation/download-exec/
// reverseshell 等文本型家族（其字符串如 eval(、/dev/tcp 在正常进程内存里也常见，会误报）。
func memYaraRuleOK(r ScanRule) bool {
	if r.standard != nil {
		return r.standard.MemorySupported()
	}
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
	yara  []*rules.YARAMemory
}

func newRuleMemAcc(configured []ScanRule) *ruleMemAcc {
	a := &ruleMemAcc{rules: configured, hit: make([]map[string]bool, len(configured)), yara: make([]*rules.YARAMemory, len(configured))}
	for i := range a.hit {
		if configured[i].standard != nil {
			a.yara[i] = configured[i].standard.NewMemory()
		} else {
			a.hit[i] = map[string]bool{}
		}
	}
	return a
}

func (a *ruleMemAcc) feed(buf []byte) {
	if len(buf) == 0 {
		return
	}
	low := bytes.ToLower(buf)
	for i, r := range a.rules {
		if m := a.yara[i]; m != nil {
			m.Feed(buf)
			continue
		}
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

type ruleMemResult struct {
	Rule, Family, Matched string
	standard              *rules.YARA
}

func (a *ruleMemAcc) results() []ruleMemResult {
	var out []ruleMemResult
	for i, r := range a.rules {
		if m := a.yara[i]; m != nil {
			if match, evidence := m.Result(); match {
				out = append(out, ruleMemResult{Rule: r.Name, Family: r.Family, Matched: strings.Join(evidence, ", "), standard: r.standard})
			}
			continue
		}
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
	return CollectMemRuleHitsScoped(procs, rules, model.SourceScope{})
}

func CollectMemRuleHitsScoped(procs []model.ProcessInfo, rules []ScanRule, scope model.SourceScope) []model.RuleHitItem {
	if !yaraMemOn.Load() {
		return nil
	}
	var fams []ScanRule
	var standard bool
	for _, r := range rules {
		if memYaraRuleOK(r) {
			fams = append(fams, r)
			standard = standard || r.standard != nil
		} else if r.standard != nil {
			scope.Record(r.standard.Source+" ["+r.Name+"]", model.SourceUnsupported, 0, "not evaluated in memory: rule needs file context or its matches cannot be evaluated reliably across memory chunks")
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
			diag := forProcMemChunks(pid, func(buf []byte, _ bool) { acc.feed(buf) })
			if standard && diag.status != model.SourceRead {
				scope.Record("pid "+shared.Itoa(int(pid)), diag.status, 0, diag.detail)
			}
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
			if r.standard == nil {
				ra.Add(75, "进程内存命中规则 ["+r.Rule+"]"+fam+"："+r.Matched+"（磁盘可能无落地）")
			} else {
				ra.Add(50, "进程内存 YARA 命中 ["+r.Rule+"]："+r.standard.Source)
			}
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
