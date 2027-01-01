package dataai

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

func wildcard(host string) bool {
	host = strings.TrimSpace(host)
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	host = strings.Trim(host, "[]")
	ip, err := netip.ParseAddr(host)
	return host == "*" || err == nil && ip.IsUnspecified()
}

func loopback(host string) bool {
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return is(host, "localhost") || err == nil && ip.Unmap().IsLoopback()
}

const (
	elasticEndpoint = "http://127.0.0.1:9200/_cat/indices?h=index"
	yarnEndpoint    = "http://127.0.0.1:8088/ws/v1/cluster/apps?limit=20"
	ollamaEndpoint  = "http://127.0.0.1:11434/api/tags"
)

type probeResult struct {
	kind string
	body []byte
}

func (c *check) probeLocal(endpoint string) (probeResult, bool) {
	switch endpoint {
	case elasticEndpoint, yarnEndpoint, ollamaEndpoint:
	default:
		return probeResult{}, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		c.src.Unavailable(endpoint, "无法构造本地只读请求")
		return probeResult{}, false
	}
	req.Header.Set("Accept", "application/json")
	if endpoint == elasticEndpoint {
		req.Header.Set("Accept", "text/plain")
	}
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			c.src.NotFound(endpoint, "本机端口未监听")
		} else {
			c.src.Unavailable(endpoint, "本地只读探测失败")
		}
		return probeResult{}, false
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		c.src.NoPermission(endpoint, "匿名请求被拒绝")
		return probeResult{}, false
	case http.StatusNotFound:
		c.src.NotFound(endpoint, "本地服务端点不存在")
		return probeResult{}, false
	default:
		c.src.Unavailable(endpoint, "本地服务返回非预期 HTTP 状态")
		return probeResult{}, false
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, configLimit+1))
	if err != nil {
		c.src.Unavailable(endpoint, "无法读取本地 HTTP 响应")
		return probeResult{}, false
	}
	if len(b) > configLimit {
		c.src.HitLimit(endpoint, len(b), "达到本地 HTTP 响应字节上限")
		return probeResult{}, false
	}
	return probeResult{kind: resp.Header.Get("X-Elastic-Product"), body: b}, true
}

var ransomIndex = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:read_me|readme_to_recover|please_read_me|meow)(?:[^a-z0-9]|$)`)
var elasticSignals = []signal{
	sig(ransomIndex.String(), "疑似勒索索引名称", high),
	sig(`\bDELETE\s+/_all\b`, "批量删除索引", high),
	sig(`\bdeleting index\b`, "删除索引记录", medium),
	sig(`\b(?:Runtime\s*\.\s*getRuntime|ProcessBuilder)\b`, "可疑脚本执行", high),
}
var elasticAuth = regexp.MustCompile(`(?i)authentication of [^\r\n]+ was terminated|failed to authenticate user`)

func elasticsearch(c *check, s service) {
	known := false
	c.configs(s, func(path string, b []byte) {
		known = len(bytes.TrimSpace(b)) != 0 || known
		c.elasticSettings(path, settings(b, ":"))
	})
	c.logs(s.logs, elasticSignals, elasticAuth)
	if data, ok := c.probe(elasticEndpoint); ok {
		if data.kind != "Elasticsearch" && (!known || !elasticIndexList.Match(data.body)) {
			c.src.Unavailable(elasticEndpoint, "无法确认响应来自 Elasticsearch")
			return
		}
		c.src.Read(elasticEndpoint, len(data.body), "")
		c.finding(elasticEndpoint, "匿名读取索引", "本机 Elasticsearch 接受未认证的索引列表请求", medium)
		if ransomIndex.Match(data.body) {
			c.finding(elasticEndpoint, "疑似勒索索引", "索引列表存在已知的勒索名称模式", high)
		}
	}
}

func (c *check) elasticSettings(path string, cfg map[string]string) {
	if is(cfg["xpack.security.enabled"], "false") {
		host := cfg["http.host"]
		if host == "" {
			host = cfg["network.host"]
		}
		score := medium
		if host != "" && !loopback(host) && !is(host, "_local_") {
			score = high
		}
		c.finding(path, "安全认证已关闭", "Elasticsearch 配置关闭 xpack 安全认证", score)
	}
	for _, key := range []string{"script.inline", "script.dynamic", "script.groovy.sandbox.enabled"} {
		if is(cfg[key], "true") {
			c.finding(path, "旧版脚本高风险设置", "配置启用旧版动态脚本或 Groovy 沙箱设置", high)
			break
		}
	}
}

var elasticIndexList = regexp.MustCompile(`^(?:[a-z0-9_.+-]+[ \t]*\r?\n)*$`)

const yarnCommandPattern = `\b(?:curl|wget|nc)\s|\bbash\s+-i\b|/dev/tcp/|\bpython\s+-c\b|\bxmrig\b|\bbase64\s+-d\b|\bget-shell\b`

var yarnCommand = regexp.MustCompile("(?i)" + yarnCommandPattern)
var hadoopSignals = []signal{
	sig(`(?:\bsubmit(?:ted|ting)?(?:application|\s+(?:a\s+)?application)\b|\bapplication_\d+_\d+\b)[^\r\n]*(?:`+yarnCommandPattern+`)`, "YARN 应用命令执行迹象", high),
	sig(`\b(?:cmd=delete(?:\s|$)|deleteSnapshot\b|FSNamesystem[^\r\n]*\bdelete\b)`, "HDFS 删除记录", medium),
}

func hadoop(c *check, s service) {
	coreModes := make(map[string]string)
	yarnPaths := make(map[string]string)
	c.configs(s, func(path string, b []byte) {
		var values struct {
			XMLName xml.Name `xml:"configuration"`
			Props   []struct {
				Name  string `xml:"name"`
				Value string `xml:"value"`
			} `xml:"property"`
		}
		if xml.Unmarshal(b, &values) != nil {
			c.src.Unavailable(path, "无法解析 Hadoop XML 配置")
			return
		}
		cfg := make(map[string]string)
		for _, v := range values.Props {
			cfg[strings.TrimSpace(v.Name)] = strings.TrimSpace(v.Value)
		}
		switch filepath.Base(path) {
		case "core-site.xml":
			auth := cfg["hadoop.security.authentication"]
			coreModes[filepath.Dir(path)] = auth
			if (auth == "" || is(auth, "simple")) && is(cfg["hadoop.http.authentication.simple.anonymous.allowed"], "true") {
				c.finding(path, "允许匿名 HTTP 请求", "Hadoop 使用 simple 认证并显式允许匿名 HTTP 请求", high)
			}
		case "yarn-site.xml":
			if wildcard(cfg["yarn.resourcemanager.webapp.address"]) {
				yarnPaths[path] = cfg["hadoop.http.authentication.type"]
			}
		}
	})
	for path, httpAuth := range yarnPaths {
		if !is(httpAuth, "kerberos") && !is(coreModes[filepath.Dir(path)], "kerberos") {
			c.finding(path, "YARN Web 面开放", "ResourceManager 在通配地址监听且未看到 Kerberos 配置", high)
		}
	}
	c.logs(s.logs, hadoopSignals, nil)
	if data, ok := c.probe(yarnEndpoint); ok {
		c.yarnResponse(data.body)
	}
}

func (c *check) yarnResponse(b []byte) {
	var response struct {
		Apps json.RawMessage `json:"apps"`
	}
	var apps struct {
		App []struct{ Name, ApplicationTags, Diagnostics string } `json:"app"`
	}
	if json.Unmarshal(b, &response) != nil || response.Apps == nil || json.Unmarshal(response.Apps, &apps) != nil {
		c.src.Unavailable(yarnEndpoint, "响应不是 YARN 应用列表")
		return
	}
	c.src.Read(yarnEndpoint, len(b), "")
	c.finding(yarnEndpoint, "匿名读取应用列表", "本机 ResourceManager 接受未认证的 REST 请求", medium)
	for _, app := range apps.App {
		if yarnCommand.MatchString(app.Name + "\n" + app.ApplicationTags + "\n" + app.Diagnostics) {
			c.finding(yarnEndpoint, "可疑 YARN 应用", "应用名称、标签或诊断信息含有命令执行迹象", high)
			break
		}
	}
}
