package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strings"

	"guardian/collector/email"
	"guardian/collector/shared"
	"guardian/ioc"
	"guardian/model"
)

type phishScanOutput struct {
	Path     string                 `json:"path"`
	Count    int                    `json:"count"`
	High     int                    `json:"high"`
	Medium   int                    `json:"medium"`
	Low      int                    `json:"low"`
	Clean    int                    `json:"clean"`
	Analyses []*email.EmailAnalysis `json:"analyses"`
	Sources  []model.SourceStatus   `json:"sources,omitempty"`
}

func runPhishScan(path, iocFile string, asJSON bool, outFile string) bool {
	analyses, sources, err := email.AnalyzePath(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "邮件钓鱼分析失败:", err)
		return false
	}

	if iocFile != "" {
		if data, err := os.ReadFile(iocFile); err != nil {
			fmt.Fprintln(os.Stderr, "读取 IOC 文件失败:", err)
		} else {
			applyIOCToPhish(analyses, ioc.Parse(string(data)))
		}
	}

	report := phishScanOutput{
		Path:     path,
		Count:    len(analyses),
		Analyses: analyses,
		Sources:  sources,
	}
	for _, a := range analyses {
		switch a.RiskLevel {
		case model.RiskHigh:
			report.High++
		case model.RiskMedium:
			report.Medium++
		case model.RiskLow:
			report.Low++
		default:
			report.Clean++
		}
	}

	if asJSON || outFile != "" {
		enc, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, "序列化 JSON 失败:", err)
			return false
		}
		if outFile != "" {
			if inInfo, err := os.Stat(path); err == nil {
				if outInfo, err := os.Stat(outFile); err == nil && os.SameFile(inInfo, outInfo) {
					fmt.Fprintln(os.Stderr, "拒绝覆盖输入样本文件:", safeField(outFile))
					return false
				}
			}
			if err := os.WriteFile(outFile, enc, 0o600); err != nil {
				fmt.Fprintln(os.Stderr, "写入输出文件失败:", err)
				return false
			}
			fmt.Printf("邮件钓鱼分析报告已写入: %s（共 %d 份，高危 %d / 中危 %d / 低危 %d / 正常 %d）\n",
				safeField(outFile), report.Count, report.High, report.Medium, report.Low, report.Clean)
			return true
		}
		fmt.Println(string(enc))
		return true
	}

	fmt.Printf("== 邮件钓鱼与宏文档离线分析: %s（共 %d 份：高危 %d / 中危 %d / 低危 %d / 正常 %d）==\n",
		safeField(path), report.Count, report.High, report.Medium, report.Low, report.Clean)
	for _, a := range analyses {
		fmt.Printf("\n[%s|分=%d] %s (%s)\n", strings.ToUpper(string(a.RiskLevel)), a.RiskScore, safeField(a.SourcePath), a.Format)
		if a.Headers.Subject != "" {
			fmt.Printf("  主题: %s\n", safeField(a.Headers.Subject))
		}
		if a.Headers.From != "" {
			fmt.Printf("  发件人: %s\n", safeField(a.Headers.From))
		}
		if a.Headers.ReplyTo != "" {
			fmt.Printf("  Reply-To: %s\n", safeField(a.Headers.ReplyTo))
		}
		if a.Headers.SPF != "" || a.Headers.DKIM != "" || a.Headers.DMARC != "" {
			fmt.Printf("  认证: SPF=%s DKIM=%s DMARC=%s\n",
				safeField(dashEmpty(a.Headers.SPF)), safeField(dashEmpty(a.Headers.DKIM)), safeField(dashEmpty(a.Headers.DMARC)))
		}
		if len(a.Headers.OriginIPs) > 0 {
			fmt.Printf("  来源外网 IP: %s\n", safeField(strings.Join(a.Headers.OriginIPs, ", ")))
		}
		for _, att := range a.Attachments {
			fmt.Printf("  附件: %s (%d 字节, SHA256=%s, 风险=%s/%d)\n",
				safeField(att.Name), att.Size, att.SHA256, att.RiskLevel, att.RiskScore)
		}
		for _, r := range a.RiskReasons {
			fmt.Printf("  - %s\n", safeField(r))
		}
	}

	var unread []model.SourceStatus
	for _, s := range sources {
		if s.Status != model.SourceRead {
			unread = append(unread, s)
		}
	}
	if len(unread) > 0 {
		fmt.Printf("\n[未完整读取的来源: %d]\n", len(unread))
		for _, s := range unread {
			fmt.Printf("  [%s] %s: %s\n", s.Status, safeField(s.Source), safeField(s.Detail))
		}
	}
	return true
}

func applyIOCToPhish(analyses []*email.EmailAnalysis, set ioc.Set) {
	if set.Empty() {
		return
	}
	for _, a := range analyses {
		var hits []string
		for _, ip := range a.Headers.OriginIPs {
			if _, ok := set.IPs[ip]; ok {
				hits = append(hits, "IOC 命中 IP "+ip)
			}
		}
		for _, dom := range []string{a.Headers.FromDomain, a.Headers.ReplyToDom, a.Headers.ReturnDom} {
			if dom != "" {
				if _, ok := set.Domains[strings.ToLower(dom)]; ok {
					hits = append(hits, "IOC 命中域名 "+dom)
				}
			}
		}
		for i := range a.Attachments {
			att := &a.Attachments[i]
			if _, ok := set.Hashes[strings.ToLower(att.SHA256)]; ok {
				hits = append(hits, "IOC 命中附件哈希 "+att.Name+"("+att.SHA256[:12]+"…)")
				if att.RiskScore < shared.RiskHighMin {
					att.RiskScore = shared.RiskHighMin
				}
				att.RiskLevel = model.RiskHigh
				att.RiskReasons = append(att.RiskReasons, "命中 IOC 哈希 "+att.SHA256)
			}
			for _, u := range att.ExtractedURLs {
				if hit := matchURLAgainstIOC(u, set); hit != "" {
					msg := "IOC 命中附件链接 " + att.Name + "(" + hit + ")"
					hits = append(hits, msg)
					if att.RiskScore < shared.RiskHighMin {
						att.RiskScore = shared.RiskHighMin
					}
					att.RiskLevel = model.RiskHigh
					att.RiskReasons = append(att.RiskReasons, msg)
				}
			}
		}
		for _, u := range a.Body.URLs {
			if hit := matchURLAgainstIOC(u, set); hit != "" {
				hits = append(hits, "IOC 命中链接 "+hit)
			}
		}
		if len(hits) > 0 {
			if a.RiskScore < shared.RiskHighMin {
				a.RiskScore = shared.RiskHighMin
			}
			a.RiskLevel = model.RiskHigh
			a.RiskReasons = append(a.RiskReasons, hits...)
		}
	}
}

func matchURLAgainstIOC(rawURL string, set ioc.Set) string {
	host := extractURLOrUNCHost(rawURL)
	if host == "" {
		return ""
	}
	for ip := range set.IPs {
		if strings.EqualFold(strings.TrimSpace(ip), host) {
			return "IP " + ip
		}
	}
	if hostAddr, err := netip.ParseAddr(host); err == nil {
		for ip := range set.IPs {
			if ipAddr, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil && ipAddr == hostAddr {
				return "IP " + ip
			}
		}
		return ""
	}
	for d := range set.Domains {
		dl := strings.ToLower(strings.TrimSuffix(d, "."))
		if host == dl || strings.HasSuffix(host, "."+dl) {
			return "域名 " + d
		}
	}
	return ""
}

func extractURLOrUNCHost(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, `\\`) {
		rest := strings.TrimPrefix(s, `\\`)
		if idx := strings.IndexAny(rest, `\/`); idx >= 0 {
			rest = rest[:idx]
		}
		return strings.ToLower(strings.TrimSuffix(rest, "."))
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

func dashEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
