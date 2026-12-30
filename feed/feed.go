// Package feed 从远程情报源（HTTP/HTTPS 返回的纯文本 IOC 列表）拉取最新特征，
// 供「拉取最新特征」功能动态更新银狐及其它威胁的 IOC，而无需改代码重编译。
package feed

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxFeedSize = 8 << 20 // 单次最多拉取 8MB，防超大响应拖垮内存

// Fetch 拉取情报源 URL 的纯文本内容（IOC：哈希 / IP / 域名 / 关键词，每行一个）。
func Fetch(url string) ([]byte, error) {
	url = strings.TrimSpace(url)
	if url == "" {
		return nil, fmt.Errorf("情报源 URL 为空")
	}
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return nil, fmt.Errorf("仅支持 http/https 情报源 URL")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Guardian-IR/1.0")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("拉取失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("拉取失败: HTTP %d", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedSize))
	if err != nil {
		return nil, fmt.Errorf("读取情报源失败: %w", err)
	}
	return normalizeFeedBody(data, resp.Header.Get("Content-Type")), nil
}

// normalizeFeedBody 自动识别情报源格式：JSON(含 ThreatFox/OTX 等) 会被解析成「每行一个 IOC」的纯文本；
// 其余按原样（纯文本 IOC 列表）返回。
func normalizeFeedBody(data []byte, contentType string) []byte {
	trimmed := bytes.TrimSpace(data)
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "json") || (len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')) {
		if out, err := iocLinesFromJSON(data); err == nil && len(out) > 0 {
			return out
		}
	}
	return data
}

// threatFoxResp ThreatFox API 响应结构（仅取需要的字段）。
type threatFoxResp struct {
	QueryStatus string `json:"query_status"`
	Data        []struct {
		IOC     string `json:"ioc"`
		IOCType string `json:"ioc_type"`
		Malware string `json:"malware"`
	} `json:"data"`
}

// FetchThreatFox 通过 ThreatFox API 按恶意家族(如 ValleyRAT/Winos)拉取最新 IOC，规整成纯文本(每行一个)。
// authKey 从 https://auth.abuse.ch 免费申请；malware 用 malpedia/ThreatFox 家族名（默认 ValleyRAT）。
func FetchThreatFox(authKey, malware string, limit int) ([]byte, error) {
	authKey = strings.TrimSpace(authKey)
	if authKey == "" {
		return nil, fmt.Errorf("ThreatFox 需要 Auth-Key（https://auth.abuse.ch 免费申请）")
	}
	if strings.TrimSpace(malware) == "" {
		malware = "ValleyRAT"
	}
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	body := fmt.Sprintf(`{"query":"malwareinfo","malware":%q,"limit":%d}`, malware, limit)

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://threatfox-api.abuse.ch/api/v1/", strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Auth-Key", authKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Guardian-IR/1.0")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ThreatFox 拉取失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ThreatFox 拉取失败: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedSize))
	if err != nil {
		return nil, err
	}

	var tf threatFoxResp
	if err := json.Unmarshal(data, &tf); err != nil {
		return nil, fmt.Errorf("ThreatFox 响应解析失败: %w", err)
	}
	if tf.QueryStatus != "ok" && len(tf.Data) == 0 {
		return nil, fmt.Errorf("ThreatFox 查询无数据(状态:%s)，请检查 Auth-Key 或家族名 %q", tf.QueryStatus, malware)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# ThreatFox %s IOC (auto-fetched)\n", malware)
	n := 0
	for _, d := range tf.Data {
		if v := normalizeIOC(d.IOC); v != "" {
			b.WriteString(v)
			b.WriteByte('\n')
			n++
		}
	}
	if n == 0 {
		return nil, fmt.Errorf("ThreatFox 返回 0 条 %q IOC", malware)
	}
	return []byte(b.String()), nil
}

// iocLinesFromJSON 从任意 JSON 情报源递归提取 IOC（命中 ioc/indicator/domain/ip/url/hash 等字段名），
// 兼容 ThreatFox(data[].ioc)、OTX、多数 JSON 导出。
func iocLinesFromJSON(data []byte) ([]byte, error) {
	var v interface{}
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, err
	}
	iocKeys := map[string]bool{
		"ioc": true, "indicator": true, "domain": true, "hostname": true,
		"ip": true, "ip_address": true, "url": true, "hash": true,
		"md5": true, "sha1": true, "sha256": true, "sha256_hash": true, "value": true,
	}
	var iocs []string
	seen := map[string]bool{}
	add := func(s string) {
		if s = normalizeIOC(s); s != "" && !seen[s] {
			seen[s] = true
			iocs = append(iocs, s)
		}
	}
	var walk func(node interface{})
	walk = func(node interface{}) {
		switch t := node.(type) {
		case map[string]interface{}:
			for k, val := range t {
				if s, ok := val.(string); ok && iocKeys[strings.ToLower(k)] {
					add(s)
				} else {
					walk(val)
				}
			}
		case []interface{}:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	if len(iocs) == 0 {
		return nil, fmt.Errorf("JSON 中未找到可识别的 IOC 字段")
	}
	return []byte(strings.Join(iocs, "\n") + "\n"), nil
}

// normalizeIOC 规整单个 IOC：url 取 host；ip:port / host:port 去端口；去首尾空白。
func normalizeIOC(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			s = u.Host
		}
	}
	if i := strings.LastIndexByte(s, ':'); i > 0 && isAllDigits(s[i+1:]) {
		s = s[:i] // 去端口
	}
	return strings.TrimSpace(s)
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
