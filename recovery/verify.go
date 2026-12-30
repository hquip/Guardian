package recovery

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"guardian/model"
	scanpkg "guardian/scan"
)

type BaselineDrift struct {
	Accounts       []string `json:"accounts"`
	Persistence    []string `json:"persistence"`
	ListeningPorts []string `json:"listeningPorts"`
	KernelModules  []string `json:"kernelModules"`
	EbpfPrograms   []string `json:"ebpfPrograms"`
	EbpfPins       []string `json:"ebpfPins"`
	WebFiles       []string `json:"webFiles"`
}

type BaselineFinding struct {
	Dimension string   `json:"dimension"`
	Item      string   `json:"item"`
	Reasons   []string `json:"reasons,omitempty"`
}

type BaselineVerifyReport struct {
	Passed            bool                           `json:"passed"`
	AddedCount        int                            `json:"addedCount"`
	RemovedCount      int                            `json:"removedCount"`
	Added             BaselineDrift                  `json:"added"`
	Removed           BaselineDrift                  `json:"removed"`
	RemainingHighRisk []BaselineFinding              `json:"remainingHighRisk"`
	Timeouts          []model.TimedOutPart           `json:"timeouts,omitempty"`
	IncompleteSources []model.SourceStatus           `json:"incompleteSources,omitempty"`
	Uncompared        []scanpkg.BaselineInventoryGap `json:"uncompared,omitempty"`
	Summary           string                         `json:"summary"`
}

// LoadBaseline 读取由 Guardian -baseline-save 导出的指纹。
func LoadBaseline(path string) (scanpkg.BaselineSnapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return scanpkg.BaselineSnapshot{}, err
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
			case "ACCT", "PERSIST", "LISTEN", "KMOD", "EBPF", "EBPF_PIN", "WEBFILE":
			default:
				ok = false
			}
			if !ok || value == "" {
				return scanpkg.BaselineSnapshot{}, fmt.Errorf("基线第 %d 行不是 Guardian 指纹", line)
			}
		}
		out = append(out, fp)
	}
	if err := s.Err(); err != nil {
		return scanpkg.BaselineSnapshot{}, err
	}
	return scanpkg.ParseBaseline(strings.Join(out, "\n")), nil
}

// VerifyBaseline 对比同一恢复目标的干净基线与恢复后复扫，不改变目标主机。
func VerifyBaseline(clean scanpkg.BaselineSnapshot, scan model.ScanResult) BaselineVerifyReport {
	diff := scanpkg.CompareBaselines(clean, scanpkg.CaptureBaseline(&scan))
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
		if (source.Status == model.SourceMissingDep && clean.WasMissingDependency(source)) || (source.Status == model.SourceHitLimit &&
			(source.Dimension == model.DimExecArtifacts || source.Dimension == model.DimFileTimeline)) {
			nonBlockingSources++
		}
	}
	nonBlockingGaps := 0
	for _, gap := range r.Uncompared {
		if gap.Baseline.State == string(model.SourceMissingDep) && gap.Current.State == string(model.SourceMissingDep) {
			nonBlockingGaps++
		}
	}
	r.Passed = r.AddedCount == 0 && r.RemovedCount == 0 && len(r.RemainingHighRisk) == 0 &&
		len(r.Uncompared) == nonBlockingGaps && len(r.Timeouts) == 0 && len(r.IncompleteSources) == nonBlockingSources
	status := "未通过"
	if r.Passed {
		status = "通过"
	}
	r.Summary = fmt.Sprintf("恢复基线复核%s：新增 %d，消失 %d，剩余高危 %d", status, r.AddedCount, r.RemovedCount, len(r.RemainingHighRisk))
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
			r.Summary += fmt.Sprintf("（其中 %d 个因基线已缺相同依赖或执行痕迹/文件时间线触发上限，不影响复核）", nonBlockingSources)
		}
	}
	return r
}

func categorizeDrift(fingerprints []string) BaselineDrift {
	d := BaselineDrift{Accounts: []string{}, Persistence: []string{}, ListeningPorts: []string{},
		KernelModules: []string{}, EbpfPrograms: []string{}, EbpfPins: []string{}, WebFiles: []string{}}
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
		case "WEBFILE":
			d.WebFiles = append(d.WebFiles, fp)
		}
	}
	return d
}

func baselineHighRisk(scan model.ScanResult) []BaselineFinding {
	out := []BaselineFinding{}
	add := func(level model.RiskLevel, dim, item string, reasons []string) {
		if level == model.RiskHigh {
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
