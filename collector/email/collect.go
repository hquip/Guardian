package email

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	PartPhishing      = "邮件钓鱼分析"
	phishChannel      = "Email Phishing"
	phishMaxFileBytes = 32 << 20
	phishMaxFiles     = 256
	phishMaxFindings  = 1000
)

var supportedStandaloneExts = map[string]bool{
	".eml": true, ".msg": true, ".mbox": true,
	".docx": true, ".docm": true, ".dotm": true, ".dotx": true,
	".xlsx": true, ".xlsm": true, ".xltm": true, ".xlam": true,
	".pptx": true, ".pptm": true, ".ppsm": true, ".potm": true,
	".doc": true, ".dot": true, ".xls": true, ".xlt": true, ".xla": true, ".ppt": true,
	".rtf": true, ".pdf": true, ".lnk": true, ".hta": true, ".html": true, ".htm": true,
	".svg": true, ".zip": true,
	".vbs": true, ".vbe": true, ".js": true, ".jse": true, ".wsf": true, ".ps1": true,
	".bat": true, ".cmd": true, ".iso": true, ".img": true, ".one": true, ".chm": true,
}

// CollectPhishing scans a file or directory of emails (.eml/.msg/.mbox) and suspicious documents
// (Office macros, RTF, PDF, LNK, HTML, ZIP) and returns EventLogItems for Guardian's scan pipeline.
// Clean emails are retained as RiskInfo with attachment SHA-256 hashes so downstream IOC annotation
// can still alert on known-bad hashes, domains, or IPs.
func CollectPhishing(path string, days int) []model.EventLogItem {
	if path == "" {
		return nil
	}
	scope := shared.SourceFor(model.DimLogAudit, PartPhishing)
	analyses := collectAnalyses(scope, path, days)
	out := make([]model.EventLogItem, 0, len(analyses))
	for _, a := range analyses {
		out = append(out, analysisToEventLog(a))
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].Time > out[j].Time
	})
	if len(out) > phishMaxFindings {
		out = out[:phishMaxFindings]
	}
	return out
}

// AnalyzePath analyzes a file or directory and returns all structured EmailAnalysis results
// (including clean items with RiskScore == 0) plus any SourceStatus records for unread files.
func AnalyzePath(path string) ([]*EmailAnalysis, []model.SourceStatus, error) {
	if path == "" {
		return nil, nil, fmt.Errorf("empty path")
	}
	if _, err := os.Stat(path); err != nil {
		return nil, nil, err
	}
	tracker := model.NewSourceTracker()
	scope := tracker.Scope(model.DimLogAudit, PartPhishing)
	analyses := collectAnalyses(scope, path, 0)
	return analyses, tracker.List(), nil
}

func collectAnalyses(scope model.SourceScope, path string, days int) []*EmailAnalysis {
	fi, err := os.Stat(path)
	if err != nil {
		recordFileError(scope, path, err, "无法访问邮件钓鱼样本路径")
		return nil
	}
	var cutoff time.Time
	if days = shared.EffectiveDays(days, 0); days > 0 {
		cutoff = time.Now().AddDate(0, 0, -days)
	}

	if !fi.IsDir() {
		if !fi.Mode().IsRegular() {
			scope.NotFound(path, "需要普通文件（.eml/.msg/.mbox 或文档/附件）")
			return nil
		}
		return analyzeSingleFile(scope, path, fi.ModTime(), cutoff)
	}

	var out []*EmailAnalysis
	var files int
	var clipped bool
	walkErr := fs.WalkDir(os.DirFS(path), ".", func(rel string, d fs.DirEntry, err error) error {
		name := path
		if rel != "." {
			name = filepath.Join(path, filepath.FromSlash(rel))
		}
		if err != nil {
			recordFileError(scope, name, err, "无法遍历邮件钓鱼样本目录")
			if rel == "." {
				return err
			}
			return nil
		}
		if shared.ScanAborted() {
			return filepath.SkipAll
		}
		if d.IsDir() || !d.Type().IsRegular() || !isSupportedPhishFile(name) {
			return nil
		}
		if files >= phishMaxFiles || len(out) >= phishMaxFindings {
			clipped = true
			return filepath.SkipAll
		}
		files++
		var modTime time.Time
		if info, err := d.Info(); err == nil {
			modTime = info.ModTime()
		}
		out = append(out, analyzeSingleFile(scope, name, modTime, cutoff)...)
		return nil
	})

	switch {
	case clipped:
		scope.HitLimit(path, len(out), "邮件钓鱼样本文件数或结果数达到上限")
	case shared.ScanAborted(), walkErr != nil:
	case files == 0:
		scope.NotFound(path, "目录中未找到支持的邮件或文档样本(.eml/.msg/.mbox/Office/PDF/RTF/LNK/ZIP/HTML)")
	default:
		scope.Read(path, files, "已枚举邮件钓鱼样本目录")
	}
	return out
}

func analyzeSingleFile(scope model.SourceScope, path string, modTime, cutoff time.Time) []*EmailAnalysis {
	f, err := os.Open(path)
	if err != nil {
		recordFileError(scope, path, err, "无法打开样本文件")
		return nil
	}
	defer f.Close()

	limited := &io.LimitedReader{R: f, N: phishMaxFileBytes}
	raw, err := io.ReadAll(limited)
	if err != nil {
		recordFileError(scope, path, err, "读取样本文件失败")
		return nil
	}
	if limited.N == 0 {
		var extra [1]byte
		if n, _ := f.Read(extra[:]); n > 0 {
			scope.HitLimit(path, 0, "样本文件超过 32 MiB 上限，已截断跳过")
			return nil
		}
	}

	ext := strings.ToLower(filepath.Ext(path))
	var results []*EmailAnalysis
	var incompleteReason string
	var parseErr error

	switch {
	case ext == ".eml":
		var a *EmailAnalysis
		a, parseErr = AnalyzeEML(path, raw)
		if parseErr == nil {
			results = []*EmailAnalysis{a}
		}
	case ext == ".mbox":
		results, incompleteReason, parseErr = AnalyzeMbox(path, raw)
	case ext == ".msg":
		var a *EmailAnalysis
		a, parseErr = AnalyzeMSG(path, raw)
		if parseErr == nil {
			results = []*EmailAnalysis{a}
		}
	default:
		att := AnalyzeAttachment(filepath.Base(path), "", raw, 0, "")
		a := &EmailAnalysis{
			SourcePath:  path,
			Format:      "document",
			Headers:     HeaderSummary{Date: modTime.Local().Format("2006-01-02 15:04:05"), DateTime: modTime},
			Attachments: []AttachmentFinding{att},
			Truncated:   att.Truncated,
			RiskLevel:   att.RiskLevel,
			RiskScore:   att.RiskScore,
			RiskReasons: att.RiskReasons,
		}
		results = []*EmailAnalysis{a}
	}

	if parseErr != nil {
		scope.Unavailable(path, "解析样本文件失败: "+parseErr.Error())
		return nil
	}

	var kept []*EmailAnalysis
	var truncated bool
	for _, r := range results {
		if r.Truncated {
			truncated = true
		}
		if r.Headers.DateTime.IsZero() && !modTime.IsZero() {
			r.Headers.DateTime = modTime
			if r.Headers.Date == "" {
				r.Headers.Date = modTime.Local().Format("2006-01-02 15:04:05")
			}
		}
		if !cutoff.IsZero() && !r.Headers.DateTime.IsZero() && r.Headers.DateTime.Before(cutoff) {
			continue
		}
		kept = append(kept, r)
	}
	var hits int
	for _, r := range kept {
		if r.RiskScore > 0 {
			hits++
		}
	}
	switch {
	case incompleteReason != "":
		scope.HitLimit(path, hits, "邮箱解析不完整: "+incompleteReason)
	case truncated:
		scope.HitLimit(path, hits, "样本包含超限的正文/附件/压缩包条目，结果可能不完整")
	default:
		scope.Read(path, hits, "已分析邮件/文档钓鱼样本")
	}
	return kept
}

func analysisToEventLog(a *EmailAnalysis) model.EventLogItem {
	category := "邮件钓鱼/伪造"
	if a.Format == "document" {
		category = "恶意附件/宏文档"
	} else {
		for _, att := range a.Attachments {
			if att.RiskScore >= shared.RiskHighMin {
				category = "钓鱼邮件(含高危附件/宏)"
				break
			}
		}
	}

	var parts []string
	parts = append(parts, "file="+filepath.Base(a.SourcePath))
	if a.Headers.Subject != "" {
		parts = append(parts, "subject="+a.Headers.Subject)
	}
	if a.Headers.From != "" {
		parts = append(parts, "from="+a.Headers.From)
	}
	if a.Headers.ReplyTo != "" {
		parts = append(parts, "reply-to="+a.Headers.ReplyTo)
	}
	if a.Headers.SPF != "" || a.Headers.DKIM != "" || a.Headers.DMARC != "" {
		parts = append(parts, fmt.Sprintf("auth=spf:%s/dkim:%s/dmarc:%s",
			nonEmpty(a.Headers.SPF, "-"),
			nonEmpty(a.Headers.DKIM, "-"),
			nonEmpty(a.Headers.DMARC, "-")))
	}
	if len(a.Headers.OriginIPs) > 0 {
		parts = append(parts, "origin_ip="+strings.Join(a.Headers.OriginIPs[:min(len(a.Headers.OriginIPs), 3)], ","))
	}
	for _, att := range a.Attachments {
		parts = append(parts, fmt.Sprintf("attach=%s(sha256:%s)", att.Name, att.SHA256))
		for _, u := range att.ExtractedURLs {
			parts = append(parts, "url="+u)
		}
	}
	for _, u := range a.Body.URLs[:min(len(a.Body.URLs), 3)] {
		parts = append(parts, "url="+u)
	}

	return model.EventLogItem{
		Time:        a.Headers.Date,
		Channel:     phishChannel,
		Category:    category,
		Detail:      strings.Join(parts, " | "),
		RiskLevel:   a.RiskLevel,
		RiskScore:   a.RiskScore,
		RiskReasons: a.RiskReasons,
	}
}

func isSupportedPhishFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return supportedStandaloneExts[ext] || highRiskExts[ext]
}

func nonEmpty(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func recordFileError(scope model.SourceScope, path string, err error, detail string) {
	switch {
	case errors.Is(err, os.ErrPermission):
		scope.NoPermission(path, detail+": "+err.Error())
	case errors.Is(err, os.ErrNotExist):
		scope.NotFound(path, detail+": "+err.Error())
	default:
		scope.Unavailable(path, detail+": "+err.Error())
	}
}
