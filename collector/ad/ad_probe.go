package ad

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"guardian/model"
)

var adRemoteChecks, adAuthProbe atomic.Bool

// SetADRemote 开启访问本机以外主机的域控检查；authProbe 另外用当前账户做 NTLM 握手实测 EPA。
func SetADRemote(remote, authProbe bool) {
	adRemoteChecks.Store(remote || authProbe)
	adAuthProbe.Store(authProbe)
}

// adHandshake 是一次 NTLM 客户端握手；binding 为 nil 时不携带通道绑定。
type adHandshake interface {
	Next(challenge []byte) ([]byte, error)
	Close()
}

type adHandshakeFactory func(target string, binding []byte) (adHandshake, error)

type adProbeResult struct {
	Status  int
	Schemes []string
	// 以下仅在握手实测时填写：服务端是否接受正确、缺失、错误的通道绑定。
	Bound, Unbound, Wrong *bool
}

func adProbeClient(verify bool) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			// NTLM 认证绑定在单条 HTTP/1.1 连接上。
			MaxConnsPerHost: 1,
			TLSNextProto:    map[string]func(string, *tls.Conn) http.RoundTripper{},
			TLSClientConfig: &tls.Config{InsecureSkipVerify: !verify},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func adProbeGet(client *http.Client, target, authorization string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	return resp, nil
}

type adAuthChallenge struct{ scheme, token string }

// adAuthChallenges 解析 WWW-Authenticate：认证方案名不区分大小写，一个头可列出多个方案。
func adAuthChallenges(header http.Header) []adAuthChallenge {
	var out []adAuthChallenge
	for _, value := range header.Values("WWW-Authenticate") {
		for _, part := range strings.Split(value, ",") {
			fields := strings.Fields(part)
			if len(fields) == 0 {
				continue
			}
			// 只认用到的方案，引号参数里的逗号切出的片段随之忽略。
			for _, scheme := range []string{"Negotiate", "NTLM", "Basic"} {
				if strings.EqualFold(fields[0], scheme) {
					c := adAuthChallenge{scheme: scheme}
					if len(fields) > 1 {
						c.token = fields[1]
					}
					out = append(out, c)
				}
			}
		}
	}
	return out
}

// adChannelBinding 按 RFC 5929 tls-server-end-point 计算通道绑定数据。
func adChannelBinding(cert *x509.Certificate) []byte {
	var sum []byte
	switch cert.SignatureAlgorithm {
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
		v := sha512.Sum384(cert.Raw)
		sum = v[:]
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
		v := sha512.Sum512(cert.Raw)
		sum = v[:]
	default:
		v := sha256.Sum256(cert.Raw)
		sum = v[:]
	}
	return append([]byte("tls-server-end-point:"), sum...)
}

// adAuthenticate 完成一次握手，返回服务端是否放行。
func adAuthenticate(client *http.Client, target, scheme, spn string, binding []byte, factory adHandshakeFactory) (bool, error) {
	// 每种变体用新连接，避免沿用上一次已认证的连接。
	client.CloseIdleConnections()
	defer client.CloseIdleConnections()
	handshake, err := factory(spn, binding)
	if err != nil {
		return false, err
	}
	defer handshake.Close()
	var challenge []byte
	challenged := false
	for range 3 {
		token, err := handshake.Next(challenge)
		if err != nil {
			return false, err
		}
		resp, err := adProbeGet(client, target, scheme+" "+base64.StdEncoding.EncodeToString(token))
		if err != nil {
			return false, err
		}
		if resp.StatusCode != http.StatusUnauthorized {
			// 没收到质询前的放行状态（重定向、403 等）不能说明认证成功。
			if resp.StatusCode >= 500 || !challenged {
				return false, fmt.Errorf("HTTP %d", resp.StatusCode)
			}
			return true, nil
		}
		challenge = nil
		for _, c := range adAuthChallenges(resp.Header) {
			if c.scheme == scheme && c.token != "" {
				challenge, err = base64.StdEncoding.DecodeString(c.token)
				if err != nil {
					return false, err
				}
			}
		}
		if challenge == nil {
			return false, nil
		}
		challenged = true
	}
	return false, errors.New("认证握手未结束")
}

// adProbeEndpoint 只发送 GET。factory 非 nil 时做握手实测；HTTPS 下仅在证书验证通过时发送凭据。
func adProbeEndpoint(target string, factory adHandshakeFactory) (adProbeResult, error) {
	var result adProbeResult
	u, err := url.Parse(target)
	if err != nil {
		return result, err
	}
	resp, err := adProbeGet(adProbeClient(false), target, "")
	if err != nil {
		return result, err
	}
	result.Status = resp.StatusCode
	for _, c := range adAuthChallenges(resp.Header) {
		if !slices.Contains(result.Schemes, c.scheme) {
			result.Schemes = append(result.Schemes, c.scheme)
		}
	}
	scheme := ""
	for _, s := range []string{"NTLM", "Negotiate"} {
		if slices.Contains(result.Schemes, s) {
			scheme = s
			break
		}
	}
	if factory == nil || scheme == "" || resp.StatusCode != http.StatusUnauthorized {
		return result, nil
	}
	client := adProbeClient(true)
	spn := "HTTP/" + u.Hostname()
	try := func(binding []byte) (*bool, error) {
		ok, err := adAuthenticate(client, target, scheme, spn, binding, factory)
		if err != nil {
			return nil, err
		}
		return &ok, nil
	}
	if u.Scheme != "https" {
		result.Unbound, err = try(nil)
		return result, err
	}
	verified, err := adProbeGet(client, target, "")
	if err != nil {
		return result, fmt.Errorf("证书未通过验证，未发送凭据: %w", err)
	}
	binding := adChannelBinding(verified.TLS.PeerCertificates[0])
	if result.Bound, err = try(binding); err != nil || !*result.Bound {
		return result, err
	}
	if result.Unbound, err = try(nil); err != nil {
		return result, err
	}
	wrong := slices.Clone(binding)
	wrong[len(wrong)-1] ^= 0xff
	result.Wrong, err = try(wrong)
	return result, err
}

type adProbeTarget struct {
	url, name string
	// guessed 表示 AD 与 IIS 配置都未公布、按约定路径试探的地址。
	guessed bool
}

func adProbeTargets(data []byte) []adProbeTarget {
	var snap adSnapshot
	if json.Unmarshal(data, &snap) != nil || snap.DC == nil || !*snap.DC {
		return nil
	}
	var targets []adProbeTarget
	seen := make(map[string]bool)
	add := func(t adProbeTarget) {
		u, err := url.Parse(t.url)
		if err != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" {
			return
		}
		if port := u.Port(); port == "80" && u.Scheme == "http" || port == "443" && u.Scheme == "https" {
			u.Host = strings.TrimSuffix(u.Host, ":"+port)
		}
		t.url = u.String()
		if key := strings.ToLower(strings.TrimSuffix(t.url, "/")); !seen[key] {
			seen[key] = true
			targets = append(targets, t)
		}
	}
	for _, service := range snap.Services {
		for _, u := range service.ProbeURLs {
			add(adProbeTarget{url: u, name: service.Name})
		}
	}
	for _, service := range snap.Services {
		if !service.LocalIIS && service.DNSHostName != "" {
			for _, scheme := range []string{"http", "https"} {
				add(adProbeTarget{url: scheme + "://" + service.DNSHostName + "/certsrv/", name: service.Name, guessed: true})
			}
		}
	}
	return targets
}

// adProbeFindings 实测 targets 并返回发现与来源状态。
func adProbeFindings(targets []adProbeTarget, factory adHandshakeFactory, isLocal func(string) bool) ([]model.PersistenceItem, model.SourceState, int, string) {
	var detail string
	var items []model.PersistenceItem
	var problems []string
	count := 0
	add := func(t adProbeTarget, score int, reason string) {
		items = append(items, finding("域控安全/ADCS", t.name, t.url, "", score, reason))
	}
	for _, t := range targets {
		u, _ := url.Parse(t.url)
		local := isLocal(u.Hostname())
		auth := factory
		if local {
			// 回环认证不经过与远程客户端相同的校验，结果不能代表可被中继与否。
			auth = nil
		}
		result, err := adProbeEndpoint(t.url, auth)
		if err != nil {
			// 按约定路径试探的地址拒绝连接，说明该主机没有提供这项服务。
			if !t.guessed || result.Status != 0 || !strings.Contains(err.Error(), "refused") {
				problems = append(problems, t.url+": "+err.Error())
			}
			if result.Status == 0 {
				continue
			}
		}
		if result.Status == http.StatusNotFound && t.guessed {
			continue
		}
		if err == nil && result.Status >= http.StatusInternalServerError {
			problems = append(problems, fmt.Sprintf("%s: HTTP %d，认证方式无法判定", t.url, result.Status))
			continue
		}
		count++
		integrated := slices.Contains(result.Schemes, "NTLM") || slices.Contains(result.Schemes, "Negotiate")
		basic := slices.Contains(result.Schemes, "Basic")
		if u.Scheme == "http" {
			switch {
			case integrated:
				reason := "ESC8 实测：HTTP 注册端点要求 Windows 身份验证，无 TLS 通道可绑定"
				if result.Unbound != nil && *result.Unbound {
					reason += "；已用当前账户完成 NTLM 认证"
				}
				add(t, 65, reason)
			case basic:
				add(t, 35, "实测：HTTP 注册端点提供 Basic 身份验证，口令以明文传输")
			case result.Status == http.StatusOK:
				add(t, 35, "实测：HTTP 注册端点允许匿名访问")
			}
			continue
		}
		if !integrated {
			if result.Status == http.StatusOK {
				add(t, 35, "实测：HTTPS 注册端点允许匿名访问")
			}
			continue
		}
		switch {
		case local:
			problems = append(problems, t.url+": 本机端点不做回环握手，EPA 需从其他主机实测")
		case factory == nil:
			problems = append(problems, t.url+": 提供 Windows 身份验证，EPA 未实测（-ad-auth-probe）")
		case result.Bound == nil || !*result.Bound:
			problems = append(problems, t.url+": 当前账户带正确通道绑定仍未通过认证，EPA 无法判定")
		case result.Unbound != nil && *result.Unbound:
			reason := "ESC8 实测：HTTPS 端点接受不带通道绑定的 NTLM 认证，扩展保护未强制执行"
			if result.Wrong != nil && *result.Wrong {
				reason = "ESC8 实测：HTTPS 端点接受错误的通道绑定，扩展保护未启用"
			}
			add(t, 65, reason)
		}
	}
	switch {
	case len(problems) > 0:
		return items, model.SourceMissingDep, count, strings.Join(problems, "；")
	case count == 0:
		return items, model.SourceNotFound, 0, "未发现可访问的注册端点"
	}
	detail = "GET 实测认证方式"
	if factory != nil {
		// Windows SSPI 总是声明支持通道绑定，IIS 的 Allow 对它与 Require 表现相同。
		detail += "与 NTLM 通道绑定；握手实测无法区分扩展保护 Allow 与 Require，以 IIS 配置为准"
	}
	return items, model.SourceRead, count, detail
}
