package recovery

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"

	"guardian/internal/collector"
)

type BaselineDrift struct {
	Accounts       []string `json:"accounts"`
	Persistence    []string `json:"persistence"`
	ListeningPorts []string `json:"listeningPorts"`
	KernelModules  []string `json:"kernelModules"`
	EbpfPrograms   []string `json:"ebpfPrograms"`
	EbpfPins       []string `json:"ebpfPins"`
}

type BaselineFinding struct {
	Dimension string   `json:"dimension"`
	Item      string   `json:"item"`
	Reasons   []string `json:"reasons,omitempty"`
}

type BaselineVerifyReport struct {
	Passed            bool                             `json:"passed"`
	AddedCount        int                              `json:"addedCount"`
	RemovedCount      int                              `json:"removedCount"`
	Added             BaselineDrift                    `json:"added"`
	Removed           BaselineDrift                    `json:"removed"`
	RemainingHighRisk []BaselineFinding                `json:"remainingHighRisk"`
	Timeouts          []collector.TimedOutPart         `json:"timeouts,omitempty"`
	IncompleteSources []collector.SourceStatus         `json:"incompleteSources,omitempty"`
	Uncompared        []collector.BaselineInventoryGap `json:"uncompared,omitempty"`
	Summary           string                           `json:"summary"`
}

// LoadBaseline 读取由 Guardian -baseline-save 导出的指纹。
func LoadBaseline(path string) (collector.BaselineSnapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return collector.BaselineSnapshot{}, err
	}
	defer f.Close()
	var out []string
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 4096), 1<<20)
	for line := 1; s.Scan(); line++ {
		fp := s.Text()
		if fp != "" && !strings.HasPrefix(fp, "#") {
			prefix, value, ok := strings.Cut(fp, "|")
			switch prefix {
			case "ACCT", "PERSIST", "LISTEN", "KMOD", "EBPF", "EBPF_PIN":
			default:
				ok = false
			}
			if !ok || value == "" {
				return collector.BaselineSnapshot{}, fmt.Errorf("基线第 %d 行不是 Guardian 指纹", line)
			}
		}
		out = append(out, fp)
	}
	if err := s.Err(); err != nil {
		return collector.BaselineSnapshot{}, err
	}
	return collector.ParseBaseline(strings.Join(out, "\n")), nil
}

// VerifyBaseline 对比同一恢复目标的干净基线与恢复后复扫，不改变目标主机。
func VerifyBaseline(clean collector.BaselineSnapshot, scan collector.ScanResult) BaselineVerifyReport {
	diff := collector.CompareBaselines(clean, collector.CaptureBaseline(&scan))
	r := BaselineVerifyReport{
		Added: categorizeDrift(diff.Added), Removed: categorizeDrift(diff.Removed),
		AddedCount: len(diff.Added), RemovedCount: len(diff.Removed),
		RemainingHighRisk: baselineHighRisk(scan),
		Timeouts:          scan.Timeouts,
		IncompleteSources: scan.IncompleteSources(),
		Uncompared:        diff.Uncompared,
	}
	nonBlockingSources := 0
	for _, source := range r.IncompleteSources {
		if source.Status == collector.SourceMissingDep || (source.Status == collector.SourceHitLimit &&
			(source.Dimension == collector.DimExecArtifacts || source.Dimension == collector.DimFileTimeline)) {
			nonBlockingSources++
		}
	}
	nonBlockingGaps := 0
	for _, gap := range r.Uncompared {
		if gap.Baseline.State == string(collector.SourceMissingDep) && gap.Current.State == string(collector.SourceMissingDep) {
			nonBlockingGaps++
		}
	}
	portDrift := ephemeralPortCount(r.Added.ListeningPorts) + ephemeralPortCount(r.Removed.ListeningPorts)
	r.Passed = r.AddedCount+r.RemovedCount == portDrift && len(r.RemainingHighRisk) == 0 &&
		len(r.Uncompared) == nonBlockingGaps && len(r.Timeouts) == 0 && len(r.IncompleteSources) == nonBlockingSources
	status := "未通过"
	if r.Passed {
		status = "通过"
	}
	r.Summary = fmt.Sprintf("恢复基线复核%s：新增 %d，消失 %d，剩余高危 %d", status, r.AddedCount, r.RemovedCount, len(r.RemainingHighRisk))
	if portDrift > 0 {
		r.Summary += fmt.Sprintf("（其中 %d 项临时端口变化不影响复核）", portDrift)
	}
	if len(r.Uncompared) > 0 {
		r.Summary += fmt.Sprintf("，%d 类清单未比对", len(r.Uncompared))
		if nonBlockingGaps > 0 {
			r.Summary += fmt.Sprintf("（其中 %d 类在基线和复扫时均缺少依赖，不影响复核）", nonBlockingGaps)
		}
	}
	if len(r.Timeouts) > 0 {
		r.Summary += fmt.Sprintf("，%d 个采集片段超时或中止", len(r.Timeouts))
	}
	if len(r.IncompleteSources) > 0 {
		r.Summary += fmt.Sprintf("，%d 个采集源未完整读取", len(r.IncompleteSources))
		if nonBlockingSources > 0 {
			r.Summary += fmt.Sprintf("（其中 %d 个因缺少依赖或执行痕迹/文件时间线触发上限，不影响复核）", nonBlockingSources)
		}
	}
	return r
}

func ephemeralPortCount(fingerprints []string) int {
	count := 0
	for _, fp := range fingerprints {
		port, err := strconv.ParseUint(strings.TrimPrefix(fp, "LISTEN|"), 10, 16)
		if err == nil && port >= 32768 && port <= 60999 {
			count++
		}
	}
	return count
}

func categorizeDrift(fingerprints []string) BaselineDrift {
	d := BaselineDrift{Accounts: []string{}, Persistence: []string{}, ListeningPorts: []string{},
		KernelModules: []string{}, EbpfPrograms: []string{}, EbpfPins: []string{}}
	for _, fp := range fingerprints {
		kind, _, _ := strings.Cut(fp, "|")
		switch kind {
		case "ACCT":
			d.Accounts = append(d.Accounts, fp)
		case "PERSIST":
			d.Persistence = append(d.Persistence, fp)
		case "LISTEN":
			d.ListeningPorts = append(d.ListeningPorts, fp)
		case "KMOD":
			d.KernelModules = append(d.KernelModules, fp)
		case "EBPF":
			d.EbpfPrograms = append(d.EbpfPrograms, fp)
		case "EBPF_PIN":
			d.EbpfPins = append(d.EbpfPins, fp)
		}
	}
	return d
}

func baselineHighRisk(scan collector.ScanResult) []BaselineFinding {
	out := []BaselineFinding{}
	add := func(level collector.RiskLevel, dim, item string, reasons []string) {
		if level == collector.RiskHigh {
			out = append(out, BaselineFinding{Dimension: dim, Item: item, Reasons: reasons})
		}
	}
	for _, p := range scan.Processes {
		add(p.RiskLevel, "进程", fmt.Sprintf("%s (PID %d)", p.Name, p.PID), p.RiskReasons)
	}
	for _, c := range scan.Connections {
		add(c.RiskLevel, "网络连接", fmt.Sprintf("%s [%s]:%d -> [%s]:%d", c.Proto, c.LocalAddr, c.LocalPort, c.RemoteAddr, c.RemotePort), c.RiskReasons)
	}
	for _, a := range scan.Accounts {
		add(a.RiskLevel, "账号", a.Username, a.RiskReasons)
	}
	for _, p := range scan.Persistence {
		add(p.RiskLevel, "自启/持久化", p.Category+" "+p.Name, p.RiskReasons)
	}
	for _, e := range scan.EventLogs {
		add(e.RiskLevel, "日志审计", e.Channel+" "+e.Category+" "+e.Detail, e.RiskReasons)
	}
	for _, f := range scan.FileTimeline {
		add(f.RiskLevel, "文件时间线", f.Path, f.RiskReasons)
	}
	for _, w := range scan.WebLogs {
		add(w.RiskLevel, "Web 日志", w.Source+" "+w.ClientIP, w.RiskReasons)
	}
	for _, c := range scan.CmdHistory {
		add(c.RiskLevel, "命令历史", c.User+" "+c.Command, c.RiskReasons)
	}
	for _, i := range scan.Integrity {
		add(i.RiskLevel, "完整性", i.Path, i.RiskReasons)
	}
	for _, h := range scan.RuleHits {
		add(h.RiskLevel, "规则命中", h.Rule+" "+h.Path, h.RiskReasons)
	}
	for _, m := range scan.MemShell {
		add(m.RiskLevel, "内存马", fmt.Sprintf("%s (PID %d)", m.Name, m.PID), m.Hits)
	}
	for _, e := range scan.ExecArtifacts {
		add(e.RiskLevel, "程序执行痕迹", e.Source+" "+e.Name, e.RiskReasons)
	}
	for _, n := range scan.NetRecon {
		add(n.RiskLevel, "网络现场快照", n.Kind+" "+n.Value, n.RiskReasons)
	}
	return out
}
