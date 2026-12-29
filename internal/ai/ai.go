// Package ai adds an optional OpenAI-compatible analysis layer.
//
// Guardian remains fully usable offline. This package is only used when an API
// key is configured, and it sends a compact incident summary instead of raw
// logs by default.
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"guardian/internal/collector"
	"guardian/internal/recovery"
	"guardian/internal/report"
)

const (
	defaultEndpoint = "https://api.openai.com/v1/responses"
	defaultModel    = "gpt-5.4-mini"
	maxBodyBytes    = 4 << 20
)

type Config struct {
	Endpoint         string
	BaseURL          string
	APIKey           string
	Model            string
	IncludeSensitive bool
	Timeout          time.Duration
}

type Report struct {
	Generated         string   `json:"generated"`
	Model             string   `json:"model"`
	Endpoint          string   `json:"endpoint"`
	Redacted          bool     `json:"redacted"`
	ExecutiveSummary  string   `json:"executiveSummary"`
	AttackChain       []string `json:"attackChain"`
	RootCause         []string `json:"rootCause"`
	RecoveryPlan      []string `json:"recoveryPlan"`
	Containment       []string `json:"containment"`
	Verification      []string `json:"verification"`
	Questions         []string `json:"questions"`
	RawModelText      string   `json:"rawModelText"`
	FallbackGenerated bool     `json:"fallbackGenerated"`
}

type Client struct {
	cfg        Config
	httpClient *http.Client
}

func NewClient(cfg Config) *Client {
	cfg = normalizeConfig(cfg)
	return &Client{cfg: cfg, httpClient: &http.Client{Timeout: cfg.Timeout}}
}

func ConfigFromEnv() Config {
	return normalizeConfig(Config{
		Endpoint: os.Getenv("GUARDIAN_AI_ENDPOINT"),
		BaseURL:  os.Getenv("GUARDIAN_AI_BASE_URL"),
		APIKey:   firstNonEmpty(os.Getenv("GUARDIAN_AI_KEY"), os.Getenv("OPENAI_API_KEY")),
		Model:    os.Getenv("GUARDIAN_AI_MODEL"),
	})
}

func (c *Client) Analyze(ctx context.Context, scan collector.ScanResult, plan recovery.Plan) (Report, error) {
	if strings.TrimSpace(c.cfg.APIKey) == "" {
		return fallbackReport(scan, plan, c.cfg), fmt.Errorf("AI API key 未配置：请设置 OPENAI_API_KEY 或 GUARDIAN_AI_KEY")
	}
	prompt, err := BuildPrompt(scan, plan, c.cfg.IncludeSensitive)
	if err != nil {
		return fallbackReport(scan, plan, c.cfg), err
	}
	reqBody := map[string]any{
		"model": c.cfg.Model,
		"input": prompt,
	}
	body, err := json.Marshal(reqBody)
	if err != nil {
		return fallbackReport(scan, plan, c.cfg), err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.Endpoint, bytes.NewReader(body))
	if err != nil {
		return fallbackReport(scan, plan, c.cfg), err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Guardian-IR/1.0")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fallbackReport(scan, plan, c.cfg), err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return fallbackReport(scan, plan, c.cfg), err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fallbackReport(scan, plan, c.cfg), fmt.Errorf("AI 接口返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	text := extractResponseText(data)
	if strings.TrimSpace(text) == "" {
		return fallbackReport(scan, plan, c.cfg), fmt.Errorf("AI 接口未返回可解析文本")
	}
	rep := parseModelText(text, c.cfg)
	rep.RawModelText = text
	rep.Redacted = !c.cfg.IncludeSensitive
	return rep, nil
}

func BuildPrompt(scan collector.ScanResult, plan recovery.Plan, includeSensitive bool) (string, error) {
	ctx := buildIncidentContext(scan, plan, includeSensitive)
	data, err := json.MarshalIndent(ctx, "", "  ")
	if err != nil {
		return "", err
	}
	return `你是资深应急响应专家。请基于 Guardian 扫描摘要生成中文恢复与溯源增强报告。

要求：
1. 不要编造不存在的证据；没有证据时明确写“证据不足”。
2. 把结论分成：管理层摘要、攻击链、根因候选、遏制动作、恢复计划、恢复后验证、仍需人工确认的问题。
3. 高危动作必须标注“需要人工确认”，不要建议在未确认备份干净前直接覆盖数据。
4. 输出 Markdown，标题使用二级标题。

Guardian 摘要 JSON：
` + string(data), nil
}

type incidentContext struct {
	Host          collector.HostInfo        `json:"host"`
	ScanTime      string                    `json:"scanTime"`
	Summary       collector.Summary         `json:"summary"`
	Recovery      recovery.Plan             `json:"recovery"`
	TopEvidence   []evidenceLine            `json:"topEvidence"`
	Timeline      []collector.TimelineEvent `json:"timeline"`
	RedactionNote string                    `json:"redactionNote"`
}

type evidenceLine struct {
	Kind   string `json:"kind"`
	Object string `json:"object"`
	Detail string `json:"detail"`
	Risk   string `json:"risk"`
}

func buildIncidentContext(scan collector.ScanResult, plan recovery.Plan, includeSensitive bool) incidentContext {
	ctx := incidentContext{
		Host:     scan.Host,
		ScanTime: scan.ScanTime,
		Summary:  scan.Summary,
		Recovery: plan,
	}
	if !includeSensitive {
		ctx.RedactionNote = "默认脱敏：路径仅保留文件名，命令行和详情已截断。"
		ctx.Host.Hostname = redactValue(ctx.Host.Hostname)
		plan.Host.Hostname = ctx.Host.Hostname
		ctx.Recovery = plan
	}
	add := func(kind, object, detail string, risk collector.RiskLevel) {
		if len(ctx.TopEvidence) >= 35 {
			return
		}
		if !includeSensitive {
			object = redactPath(object)
			detail = truncate(redactPath(detail), 220)
		}
		ctx.TopEvidence = append(ctx.TopEvidence, evidenceLine{kind, object, detail, string(risk)})
	}
	for _, p := range scan.Processes {
		if isRisk(p.RiskLevel) {
			add("进程", p.Name, p.Exe+" "+p.Cmdline+" "+strings.Join(p.RiskReasons, "；"), p.RiskLevel)
		}
	}
	for _, c := range scan.Connections {
		if isRisk(c.RiskLevel) {
			add("网络", fmt.Sprintf("%s:%d", c.RemoteAddr, c.RemotePort), c.ProcessName+" "+strings.Join(c.RiskReasons, "；"), c.RiskLevel)
		}
	}
	for _, p := range scan.Persistence {
		if isRisk(p.RiskLevel) {
			add("持久化", p.Category+" "+p.Name, p.Command+" "+p.Location+" "+strings.Join(p.RiskReasons, "；"), p.RiskLevel)
		}
	}
	for _, f := range scan.FileTimeline {
		if isRisk(f.RiskLevel) {
			add("文件", f.Name, f.Path+" "+strings.Join(f.RiskReasons, "；"), f.RiskLevel)
		}
	}
	for _, e := range scan.EventLogs {
		if isRisk(e.RiskLevel) {
			add("日志", fmt.Sprintf("%s/%d", e.Channel, e.EventID), e.Category+" "+e.Detail+" "+strings.Join(e.RiskReasons, "；"), e.RiskLevel)
		}
	}
	for i, e := range scan.Timeline {
		if i >= 25 {
			break
		}
		if !includeSensitive {
			e.Summary = redactPath(e.Summary)
			e.Detail = truncate(redactPath(e.Detail), 220)
		}
		ctx.Timeline = append(ctx.Timeline, e)
	}
	return ctx
}

func HTML(rep Report) ([]byte, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"UTF-8\"><title>Guardian AI 专家报告</title>")
	b.WriteString(`<style>body{background:#0f121c;color:#e6e9f0;font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;padding:28px;line-height:1.7}pre{white-space:pre-wrap;background:#161b29;border:1px solid #2a3147;border-radius:8px;padding:16px}h1{font-size:24px}.sub{color:#94a3b8}</style></head><body>`)
	b.WriteString("<h1>Guardian AI 专家溯源与恢复报告</h1>")
	fmt.Fprintf(&b, "<div class=\"sub\">模型：%s · 生成时间：%s · 脱敏：%v</div>", htmlEscape(rep.Model), htmlEscape(rep.Generated), rep.Redacted)
	b.WriteString("<pre>")
	b.WriteString(htmlEscape(rep.RawModelText))
	b.WriteString("</pre></body></html>")
	return []byte(b.String()), nil
}

func JSON(rep Report) ([]byte, error) {
	return json.MarshalIndent(rep, "", "  ")
}

func fallbackReport(scan collector.ScanResult, plan recovery.Plan, cfg Config) Report {
	rr := report.BuildRecoveryReport(scan)
	lines := []string{
		"## 管理层摘要",
		rr.Summary,
		"",
		"## 恢复计划",
		"推荐恢复模式：" + rr.RestoreMode,
		"事件等级：" + rr.IncidentLevel + "，置信度：" + rr.Confidence,
		"",
		"## 关键动作",
	}
	for _, a := range plan.Actions {
		lines = append(lines, "- ["+a.Mode+"] "+a.Name+"："+a.Reason)
	}
	return Report{
		Generated:         time.Now().Format(time.RFC3339),
		Model:             cfg.Model,
		Endpoint:          cfg.Endpoint,
		Redacted:          !cfg.IncludeSensitive,
		ExecutiveSummary:  rr.Summary,
		RecoveryPlan:      lines,
		RawModelText:      strings.Join(lines, "\n"),
		FallbackGenerated: true,
	}
}

func extractResponseText(data []byte) string {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return ""
	}
	if s, ok := raw["output_text"].(string); ok {
		return s
	}
	var out []string
	if arr, ok := raw["output"].([]any); ok {
		for _, item := range arr {
			obj, _ := item.(map[string]any)
			content, _ := obj["content"].([]any)
			for _, c := range content {
				co, _ := c.(map[string]any)
				if s, ok := co["text"].(string); ok {
					out = append(out, s)
				}
			}
		}
	}
	return strings.Join(out, "\n")
}

func parseModelText(text string, cfg Config) Report {
	return Report{
		Generated:    time.Now().Format(time.RFC3339),
		Model:        cfg.Model,
		Endpoint:     cfg.Endpoint,
		RawModelText: text,
	}
}

func normalizeConfig(cfg Config) Config {
	if cfg.Endpoint == "" {
		if cfg.BaseURL != "" {
			cfg.Endpoint = responsesEndpoint(cfg.BaseURL)
		} else {
			cfg.Endpoint = defaultEndpoint
		}
	}
	if cfg.Model == "" {
		cfg.Model = defaultModel
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 90 * time.Second
	}
	return cfg
}

func responsesEndpoint(baseURL string) string {
	baseURL = strings.TrimSpace(baseURL)
	if baseURL == "" {
		return defaultEndpoint
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return baseURL
	}
	path := strings.TrimRight(u.Path, "/")
	switch {
	case strings.HasSuffix(path, "/v1/responses"):
		u.Path = path
	case strings.HasSuffix(path, "/responses"):
		u.Path = path
	case strings.HasSuffix(path, "/v1"):
		u.Path = path + "/responses"
	default:
		u.Path = path + "/v1/responses"
	}
	return u.String()
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func isRisk(level collector.RiskLevel) bool {
	return level == collector.RiskHigh || level == collector.RiskMedium
}

func redactValue(s string) string {
	if s == "" {
		return ""
	}
	return "redacted-" + fmt.Sprintf("%x", len(s))
}

func redactPath(s string) string {
	if s == "" {
		return ""
	}
	fields := strings.Fields(s)
	for i, f := range fields {
		if strings.Contains(f, `\`) || strings.Contains(f, `/`) {
			fields[i] = filepath.Base(strings.ReplaceAll(f, `\`, `/`))
		}
	}
	return strings.Join(fields, " ")
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}

func htmlEscape(s string) string {
	repl := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return repl.Replace(s)
}
