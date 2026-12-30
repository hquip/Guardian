package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"guardian/model"
	"guardian/report"
	"guardian/scan"
)

type caseCLIConfig struct {
	Inputs      []string
	WindowHours int
	AsJSON      bool
	JSONOut     string
	HTMLOut     string
	CSVOut      string
}

func canonicalPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real
	}
	if realDir, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		return filepath.Join(realDir, filepath.Base(abs))
	}
	return abs
}

func checkOutputNotOverwritingInputs(scans []scan.LoadedScan, outputs ...string) error {
	inputPaths := make(map[string]string, len(scans))
	for _, s := range scans {
		if s.SourceFile != "" {
			inputPaths[canonicalPath(s.SourceFile)] = s.SourceFile
		}
	}
	for _, out := range outputs {
		if strings.TrimSpace(out) == "" {
			continue
		}
		if orig, clash := inputPaths[canonicalPath(out)]; clash {
			return fmt.Errorf("输出路径 %s 与输入扫描证据文件 %s 冲突，已拒绝覆盖原始证据", safeField(out), safeField(orig))
		}
	}
	return nil
}

func splitCorrelateInputs(raw string, extra []string) []string {
	var paths []string
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			paths = append(paths, p)
		}
	}
	for _, p := range extra {
		if p = strings.TrimSpace(p); p != "" {
			paths = append(paths, p)
		}
	}
	return paths
}

func runCorrelateCLI(cfg caseCLIConfig, stdout, stderr io.Writer) bool {
	scans, issues := scan.LoadScanFiles(cfg.Inputs)
	if len(scans) == 0 {
		fmt.Fprintln(stderr, "多主机关联失败：未加载到任何有效的 Guardian 扫描结果 JSON。")
		for _, iss := range issues {
			fmt.Fprintf(stderr, "  - %s: %s\n", safeField(iss.Path), safeField(iss.Reason))
		}
		return false
	}

	if err := checkOutputNotOverwritingInputs(scans, cfg.JSONOut, cfg.HTMLOut, cfg.CSVOut); err != nil {
		fmt.Fprintln(stderr, "多主机关联中止:", err)
		return false
	}

	var win time.Duration
	if cfg.WindowHours > 0 {
		win = time.Duration(cfg.WindowHours) * time.Hour
	}
	res := scan.CorrelateCase(scans, issues, scan.CaseOptions{Window: win})

	statusOut := stdout
	if cfg.AsJSON {
		statusOut = stderr
	}
	wroteFile := false
	if cfg.JSONOut != "" {
		data, err := report.CaseJSON(res)
		if err != nil {
			fmt.Fprintln(stderr, "生成多主机关联 JSON 失败:", err)
			return false
		}
		if err := os.WriteFile(cfg.JSONOut, data, 0o600); err != nil {
			fmt.Fprintln(stderr, "写入 JSON 失败:", err)
			return false
		}
		fmt.Fprintf(statusOut, "已写入多主机关联 JSON: %s\n", cfg.JSONOut)
		wroteFile = true
	}
	if cfg.HTMLOut != "" {
		data, err := report.CaseHTML(res)
		if err != nil {
			fmt.Fprintln(stderr, "生成多主机关联 HTML 失败:", err)
			return false
		}
		if err := os.WriteFile(cfg.HTMLOut, data, 0o600); err != nil {
			fmt.Fprintln(stderr, "写入 HTML 失败:", err)
			return false
		}
		fmt.Fprintf(statusOut, "已写入多主机关联 HTML 报告: %s\n", cfg.HTMLOut)
		wroteFile = true
	}
	if cfg.CSVOut != "" {
		data, err := report.CaseCSV(res)
		if err != nil {
			fmt.Fprintln(stderr, "生成案件时间线 CSV 失败:", err)
			return false
		}
		if err := os.WriteFile(cfg.CSVOut, data, 0o600); err != nil {
			fmt.Fprintln(stderr, "写入 CSV 失败:", err)
			return false
		}
		fmt.Fprintf(statusOut, "已导出案件级时间线 CSV: %s（%d 条定时事件，%d 条无时间戳事件）\n",
			cfg.CSVOut, len(res.Timeline), len(res.UntimedTimeline))
		wroteFile = true
	}

	if cfg.AsJSON {
		data, err := report.CaseJSON(res)
		if err != nil {
			fmt.Fprintln(stderr, "生成多主机关联 JSON 失败:", err)
			return false
		}
		_, _ = stdout.Write(data)
		fmt.Fprintln(stdout)
		return true
	}

	if !wroteFile {
		printCaseSummary(stdout, res)
	} else if len(res.LoadIssues) > 0 {
		fmt.Fprintf(stderr, "注意：%d 个输入文件加载失败（已记入报告盲区）：\n", len(res.LoadIssues))
		for _, iss := range res.LoadIssues {
			fmt.Fprintf(stderr, "  - %s: %s\n", safeField(iss.Path), safeField(iss.Reason))
		}
	}
	return true
}

func printCaseSummary(w io.Writer, c model.CaseCorrelation) {
	fmt.Fprintf(w, "== Guardian 多主机案件关联摘要（%d 台主机）==\n", c.Summary.HostCount)
	fmt.Fprintf(w, "%s\n", safeField(c.Summary.Narrative))
	if c.Summary.WindowStart != "" {
		fmt.Fprintf(w, "时间线跨度: %s ~ %s（%d 条定时事件，%d 条无时间戳事件）\n",
			safeField(c.Summary.WindowStart), safeField(c.Summary.WindowEnd), c.Summary.TimelineCount, c.Summary.UntimedTimelineCount)
	}

	fmt.Fprintln(w, "\n[主机清单]")
	for _, h := range c.Hosts {
		ips := "-"
		if len(h.LocalIPs) > 0 {
			ips = strings.Join(h.LocalIPs, ",")
		}
		fmt.Fprintf(w, "  %s %-20s 角色=%-8s 高危=%d 可疑=%d IP=%s\n",
			safeField(h.ID), safeField(h.Hostname), safeField(h.RoleLabel), h.HighCount, h.MediumCount, safeField(ips))
	}

	if len(c.LateralChains) > 0 {
		fmt.Fprintf(w, "\n[多跳攻击路径（%d）]\n", len(c.LateralChains))
		for _, ch := range c.LateralChains {
			fmt.Fprintf(w, "  [%s|%s] %s: %s\n", ch.RiskLevel, ch.Confidence, safeField(ch.ID), safeField(ch.Summary))
		}
	}

	if len(c.LateralEdges) > 0 {
		fmt.Fprintf(w, "\n[跨主机横向边（%d）]\n", len(c.LateralEdges))
		for _, e := range c.LateralEdges {
			fmt.Fprintf(w, "  %s [%s|%s] %s -> %s (%s) %s\n",
				safeField(e.ID), e.RiskLevel, e.Confidence, safeField(e.FromLabel), safeField(e.ToLabel), safeField(e.Technique), safeField(e.Reason))
		}
	}

	if len(c.SharedIndicators) > 0 {
		fmt.Fprintf(w, "\n[跨主机共享指标（%d）]\n", len(c.SharedIndicators))
		for _, ind := range c.SharedIndicators {
			fmt.Fprintf(w, "  [%s] %s %s -> 主机=%s (%d次)\n",
				ind.RiskLevel, safeField(ind.KindLabel), safeField(ind.Value), safeField(strings.Join(ind.Hostnames, ",")), ind.Count)
		}
	}

	if len(c.UnscannedPeers) > 0 {
		fmt.Fprintf(w, "\n[未纳入扫描的可疑内网对端（%d）]\n", len(c.UnscannedPeers))
		for _, p := range c.UnscannedPeers {
			fmt.Fprintf(w, "  [%s] %s (%s) 关联主机=%s %s\n",
				p.RiskLevel, safeField(p.IP), safeField(p.Direction), safeField(strings.Join(p.SeenFromHostnames, ",")), safeField(p.Reason))
		}
	}

	if len(c.Gaps) > 0 {
		fmt.Fprintf(w, "\n[输入异常与采集盲区（%d）]\n", len(c.Gaps))
		for _, g := range c.Gaps {
			prefix := g.Scope
			if g.Hostname != "" {
				prefix = g.HostID + "/" + g.Hostname + " " + g.Scope
			}
			fmt.Fprintf(w, "  - [%s] %s\n", safeField(prefix), safeField(g.Reason))
		}
	}
}
