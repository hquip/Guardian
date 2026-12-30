package vmware

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	PartLive         = "vCenter/ESXi 实时只读检查"
	sessionAPI       = "/api/session"
	legacySessionAPI = "/rest/com/vmware/cis/session"
	liveMaxBody      = 16 << 20
)

type LiveOptions struct {
	Enabled         bool
	URL, User, Pass string
	Insecure        bool
	Timeout         time.Duration
}

type liveClient struct {
	client  *http.Client
	base    string
	session string
	legacy  bool
	scope   model.SourceScope
}

func CollectLive(opt LiveOptions) []model.EventLogItem {
	if !opt.Enabled || shared.ScanAborted() {
		return nil
	}
	scope := shared.SourceFor(model.DimLogAudit, PartLive)
	u, err := url.Parse(strings.TrimSpace(firstValue(opt.URL, "GOVC_URL", "VCENTER_URL")))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		scope.Unavailable(sessionAPI, "需要无凭据、路径或查询参数的 HTTPS vCenter URL")
		return nil
	}
	user := firstValue(opt.User, "GOVC_USERNAME", "VCENTER_USER")
	pass := firstValue(opt.Pass, "GOVC_PASSWORD", "VCENTER_PASSWORD")
	if user == "" || pass == "" {
		scope.NoPermission(sessionAPI, "未配置 vCenter 用户名或密码")
		return nil
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 20 * time.Second
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: opt.Insecure},
	}
	c := liveClient{
		client: &http.Client{
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		base: "https://" + u.Host, scope: scope,
	}
	defer c.client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), opt.Timeout)
	defer cancel()
	if abort := shared.AbortChan(); abort != nil {
		go func() {
			select {
			case <-abort:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	sessionPath := sessionAPI
	status, data := c.request(ctx, http.MethodPost, sessionPath, user, pass)
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
		c.failed(sessionPath, status)
		sessionPath = legacySessionAPI
		c.legacy = true
		status, data = c.request(ctx, http.MethodPost, sessionPath, user, pass)
		if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
			scope.Unavailable(sessionPath, fmt.Sprintf("无法建立 VMware API 会话：HTTP %d", status))
			return nil
		}
	}
	if !c.decoded(sessionPath, status, data, &c.session) {
		return nil
	}
	if strings.TrimSpace(c.session) == "" || strings.ContainsAny(c.session, "\r\n") {
		scope.Unavailable(sessionPath, "会话响应未提供有效令牌")
		return nil
	}
	scope.Read(sessionPath, 1, "已建立 vCenter 只读检查会话")
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), min(opt.Timeout, 5*time.Second))
		defer stop()
		status, _ := c.request(cleanup, http.MethodDelete, sessionPath, "", "")
		if status >= 200 && status < 300 {
			scope.Read("DELETE "+sessionPath, 1, "已注销 vCenter 会话")
		} else {
			c.failed("DELETE "+sessionPath, status)
		}
	}()
	return c.inspect(ctx)
}

func firstValue(value string, env ...string) string {
	if value == "" {
		for _, name := range env {
			if value = os.Getenv(name); value != "" {
				break
			}
		}
	}
	return value
}

func (c liveClient) request(ctx context.Context, method, path, user, pass string) (int, []byte) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, nil)
	if err != nil {
		return 0, nil
	}
	req.Header.Set("Accept", "application/json")
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	if c.session != "" {
		req.Header.Set("vmware-api-session-id", c.session)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, nil
	}
	if method == http.MethodDelete {
		return resp.StatusCode, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, liveMaxBody+1))
	if err != nil {
		return 0, nil
	}
	if len(data) > liveMaxBody {
		return -1, nil
	}
	return resp.StatusCode, data
}

func (c liveClient) failed(source string, status int) {
	switch status {
	case 0:
		c.scope.Unavailable(source, "VMware API 网络、TLS 或读取失败")
	case -1:
		c.scope.HitLimit(source, 0, "VMware API 响应超过字节上限")
	case http.StatusUnauthorized, http.StatusForbidden:
		c.scope.NoPermission(source, fmt.Sprintf("HTTP %d", status))
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		c.scope.NotFound(source, fmt.Sprintf("HTTP %d", status))
	default:
		c.scope.Unavailable(source, fmt.Sprintf("HTTP %d", status))
	}
}

func (c liveClient) decoded(path string, status int, data []byte, result any) bool {
	if status < 200 || status >= 300 {
		c.failed(path, status)
		return false
	}
	var wrapper struct{ Value json.RawMessage }
	if json.Unmarshal(data, &wrapper) == nil && len(wrapper.Value) != 0 {
		data = wrapper.Value
	}
	if strings.TrimSpace(string(data)) == "null" || json.Unmarshal(data, result) != nil {
		c.scope.Unavailable(path, "VMware API JSON 响应格式无效")
		return false
	}
	return true
}

func (c liveClient) get(ctx context.Context, path string, result any) (string, bool) {
	status, data := c.request(ctx, http.MethodGet, path, "", "")
	if c.legacy && (status == http.StatusNotFound || status == http.StatusMethodNotAllowed) {
		c.failed(path, status)
		path = "/rest" + strings.TrimPrefix(path, "/api")
		status, data = c.request(ctx, http.MethodGet, path, "", "")
	}
	return path, c.decoded(path, status, data, result)
}

func (c liveClient) inspect(ctx context.Context) []model.EventLogItem {
	var out []model.EventLogItem
	add := func(source, rule string, score int) {
		out = append(out, finding{evidence: evidence{path: source}, rule: rule, score: score}.event(PartLive))
	}
	var hosts []struct {
		Host            string
		Name            string
		ConnectionState string `json:"connection_state"`
	}
	if hostPath, ok := c.get(ctx, "/api/vcenter/host", &hosts); ok {
		start := len(out)
		for _, host := range hosts {
			if len(out) == maxFindings {
				break
			}
			switch strings.ToUpper(host.ConnectionState) {
			case "DISCONNECTED", "NOT_RESPONDING":
				name := host.Name
				if name == "" {
					name = host.Host
				}
				add(hostPath+" "+name, "ESXi 主机断连或无响应", 50)
			}
		}
		c.inventoryStatus(hostPath, len(hosts), len(out)-start, len(out) == maxFindings)
	}
	var vms []struct{ Name string }
	if vmPath, ok := c.get(ctx, "/api/vcenter/vm", &vms); ok {
		start := len(out)
		for _, vm := range vms {
			if len(out) == maxFindings {
				break
			}
			if ransomwareName(vm.Name) {
				add(vmPath+" "+vm.Name, "虚拟机名称含勒索文件标记", 75)
			}
		}
		c.inventoryStatus(vmPath, len(vms), len(out)-start, len(out) == maxFindings)
	}
	for _, service := range []string{"ssh", "shell"} {
		path := "/api/appliance/access/" + service
		var enabled bool
		var ok bool
		if service == "ssh" {
			if path, ok = c.get(ctx, path, &enabled); !ok {
				continue
			}
		} else {
			var config struct{ Enabled *bool }
			if path, ok = c.get(ctx, path, &config); !ok {
				continue
			}
			if config.Enabled == nil {
				c.scope.Unavailable(path, "Shell 响应缺少 enabled 字段")
				continue
			}
			enabled = *config.Enabled
		}
		count := 0
		if enabled {
			if len(out) == maxFindings {
				c.scope.HitLimit(path, 0, "VMware API 命中数达到上限")
				continue
			}
			add(path, "VCSA "+strings.ToUpper(service)+" 已启用", 50)
			count++
		}
		c.scope.Read(path, count, "已检查 VCSA 服务状态")
	}
	return out
}

func (c liveClient) inventoryStatus(path string, records, findings int, clipped bool) {
	if clipped {
		c.scope.HitLimit(path, findings, "VMware API 命中数达到上限")
	} else {
		c.scope.Read(path, records, "已读取 vCenter 清单")
	}
}
