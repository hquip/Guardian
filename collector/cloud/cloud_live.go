package cloud

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	PartLive        = "云暴露面实时检查"
	cloudMaxBuckets = 64
	cloudMaxPages   = 32
	cloudMaxBody    = 16 << 20
)

type cloudLiveClient struct {
	ctx      context.Context
	http     *http.Client
	scope    model.SourceScope
	endpoint *url.URL
	creds    cloudCredentials
	region   string
	sample   int
}

type cloudLiveError struct {
	status int
	code   string
	region string
	limit  bool
}

func (e *cloudLiveError) Error() string {
	code := ""
	if cloudPostureID.MatchString(e.code) && !shared.IsCloudAccessKey(e.code) {
		code = " " + e.code
	}
	return fmt.Sprintf("HTTP %d%s", e.status, code)
}

func (c cloudLiveClient) request(u url.URL, sign func(*http.Request)) ([]byte, error) {
	req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("无法构造云 API 请求")
	}
	sign(req)
	resp, err := c.http.Do(req)
	if err != nil {
		if c.ctx.Err() != nil {
			return nil, c.ctx.Err()
		}
		return nil, errors.New("云 API 网络请求失败")
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, cloudMaxBody+1))
	if err != nil {
		return nil, errors.New("无法读取云 API 响应")
	}
	if len(data) > cloudMaxBody {
		return nil, &cloudLiveError{limit: true}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var body struct {
			Code      string
			ErrorCode string `xml:"Errors>Error>Code"`
		}
		_ = xml.Unmarshal(data, &body)
		if body.Code == "" {
			body.Code = body.ErrorCode
		}
		return nil, &cloudLiveError{status: resp.StatusCode, code: body.Code, region: resp.Header.Get("X-Amz-Bucket-Region")}
	}
	return data, nil
}

func (c cloudLiveClient) failed(source string, err error) {
	var api *cloudLiveError
	switch {
	case errors.As(err, &api) && api.limit:
		c.scope.HitLimit(source, 0, "云 API 响应超过字节上限")
	case api != nil && (api.status == 401 || api.status == 403):
		c.scope.NoPermission(source, err.Error())
	default:
		c.scope.MissingDep(source, err.Error())
	}
}

func cloudXML(data []byte, result any) error {
	if xml.Unmarshal(data, result) != nil {
		return errors.New("不符合预期的云 API XML 响应")
	}
	return nil
}

func cloudCustomEndpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("无效的云 API 自定义端点")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback())) {
		return nil, errors.New("云 API 自定义端点需要 HTTPS；仅回环地址允许 HTTP")
	}
	return u, nil
}

func cloudEnv(names ...string) string {
	for _, name := range names {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			return value
		}
	}
	return ""
}

func cloudRule(source, proto string, from, to, priority int, allow bool) (cloudIngress, bool) {
	prefix, err := netip.ParsePrefix(source)
	if err != nil {
		return cloudIngress{}, false
	}
	var p int
	switch strings.ToLower(proto) {
	case "-1", "all":
		p = -1
	case "tcp":
		p = 6
	case "udp":
		p = 17
	case "icmp":
		p = 1
	case "icmpv6":
		p = 58
	case "gre":
		p = 47
	default:
		p, err = strconv.Atoi(proto)
		if err != nil || p < 0 || p > 255 {
			return cloudIngress{}, false
		}
	}
	if p != 6 && p != 17 || from == -1 && to == -1 {
		from, to = 0, 65535
	}
	if from < 0 || to < from || to > 65535 {
		return cloudIngress{}, false
	}
	return cloudIngress{source: prefix.Masked(), protocol: p, from: from, to: to, priority: priority, allow: allow}, true
}

func cloudPublicIPv6(value string) bool {
	ip, err := netip.ParseAddr(value)
	return err == nil && netip.MustParsePrefix("2000::/3").Contains(ip)
}

type LiveOptions struct {
	Enabled                             bool
	Provider, Region, Endpoint, Account string
	ObjectSample                        int
	Timeout                             time.Duration
}

func CollectLive(opt LiveOptions) []model.EventLogItem {
	if !opt.Enabled {
		return nil
	}
	scope := shared.SourceFor(model.DimLogAudit, PartLive)
	provider := strings.ToLower(strings.TrimSpace(opt.Provider))
	region, endpoint := opt.Region, opt.Endpoint
	aws := cloudAWSCredentials()
	ali := cloudCredentials{
		key:    cloudEnv("ALIBABA_CLOUD_ACCESS_KEY_ID", "OSS_ACCESS_KEY_ID"),
		secret: cloudEnv("ALIBABA_CLOUD_ACCESS_KEY_SECRET", "OSS_ACCESS_KEY_SECRET"),
		token:  cloudEnv("ALIBABA_CLOUD_SECURITY_TOKEN", "OSS_SECURITY_TOKEN"),
	}
	if provider == "" || provider == "auto" {
		switch {
		case aws.key != "" && aws.secret != "" && ali.key != "" && ali.secret != "":
			scope.MissingDep(PartLive, "同时配置了 AWS 和阿里云凭据；请指定 -cloud-provider")
			return nil
		case ali.key != "" && ali.secret != "":
			provider = "aliyun"
		default:
			provider = "aws"
		}
	}
	cred := aws
	switch provider {
	case "aws":
		if region == "" {
			region = cloudEnv("AWS_REGION", "AWS_DEFAULT_REGION")
		}
		if region == "" {
			region = "us-east-1"
		}
		if endpoint == "" {
			endpoint = cloudEnv("AWS_ENDPOINT_URL")
		}
	case "aliyun":
		cred = ali
		if region == "" {
			region = cloudEnv("ALIBABA_CLOUD_REGION_ID", "OSS_REGION")
		}
		if region == "" {
			scope.MissingDep("aliyun region", "请使用 -cloud-region 指定阿里云地域")
			return nil
		}
	default:
		scope.MissingDep(PartLive, "-cloud-provider 必须是 auto、aws 或 aliyun")
		return nil
	}
	if cred.key == "" || cred.secret == "" {
		scope.MissingDep(provider+" credentials", "未配置云 API 只读凭据")
		return nil
	}
	if !cloudRegionName(region) {
		scope.MissingDep(provider+" region", "无效的云地域")
		return nil
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	if abort := shared.AbortChan(); abort != nil {
		go func(done <-chan struct{}) {
			select {
			case <-abort:
				stop()
			case <-done:
			}
		}(ctx.Done())
	}
	if timeout := opt.Timeout; timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	c := cloudLiveClient{ctx: ctx, scope: scope, creds: cred, region: region, sample: opt.ObjectSample,
		http: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if c.sample <= 0 {
		c.sample = 20
	}
	if c.sample > 100 {
		c.sample = 100
	}
	if endpoint != "" {
		var err error
		c.endpoint, err = cloudCustomEndpoint(endpoint)
		if err != nil {
			c.failed(provider+" endpoint", err)
			return nil
		}
	}
	if provider == "aliyun" {
		return c.collectAliyun()
	}
	return c.collectAWS(opt.Account)
}

func cloudRegionName(value string) bool {
	if len(value) < 2 || len(value) > 40 || value[0] == '-' || value[len(value)-1] == '-' {
		return false
	}
	for _, c := range value {
		if c != '-' && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func cloudURL(endpoint *url.URL, host, path string, q url.Values) url.URL {
	u := url.URL{Scheme: "https", Host: host}
	if endpoint != nil {
		u = *endpoint
	}
	u.Path = strings.TrimRight(u.Path, "/") + path
	u.RawPath = cloudAWSPath(u.Path)
	u.RawQuery = cloudAWSQuery(q)
	return u
}
