package ad

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"guardian/model"
)

type fakeHandshake struct{ binding []byte }

func (f fakeHandshake) Next(challenge []byte) ([]byte, error) {
	if challenge == nil {
		return []byte("type1"), nil
	}
	return append([]byte("type3:"), f.binding...), nil
}
func (fakeHandshake) Close() {}

// fakeNTLM 模拟扩展保护策略；Allow 放行不声明通道绑定的客户端。
func fakeNTLM(policy string, binding *[]byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		value, ok := strings.CutPrefix(r.Header.Get("Authorization"), "NTLM ")
		token, _ := base64.StdEncoding.DecodeString(value)
		if got, type3 := bytes.CutPrefix(token, []byte("type3:")); type3 {
			if policy == "None" || bytes.Equal(got, *binding) || policy == "Allow" && len(got) == 0 {
				return
			}
			ok = false
		}
		challenge := "NTLM"
		if ok {
			challenge = "NTLM " + base64.StdEncoding.EncodeToString([]byte("type2"))
		}
		w.Header().Set("WWW-Authenticate", challenge)
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func TestADProbeExtendedProtection(t *testing.T) {
	factory := func(_ string, binding []byte) (adHandshake, error) { return fakeHandshake{binding}, nil }
	for policy, want := range map[string]string{"None": "错误的通道绑定", "Allow": "不带通道绑定", "Require": ""} {
		var binding []byte
		server := httptest.NewTLSServer(fakeNTLM(policy, &binding))
		binding = adChannelBinding(server.Certificate())
		// 测试证书不受信任：不发送凭据。
		result, err := adProbeEndpoint(server.URL, factory)
		if err == nil || result.Bound != nil || result.Status != http.StatusUnauthorized {
			t.Fatalf("%s: untrusted certificate: %+v %v", policy, result, err)
		}
		client := server.Client()
		bound, err := adAuthenticate(client, server.URL, "NTLM", "HTTP/x", binding, factory)
		if err != nil || !bound {
			t.Fatalf("%s: bound %t %v", policy, bound, err)
		}
		unbound, _ := adAuthenticate(client, server.URL, "NTLM", "HTTP/x", nil, factory)
		wrong, _ := adAuthenticate(client, server.URL, "NTLM", "HTTP/x", []byte("wrong"), factory)
		got := map[string]bool{"错误的通道绑定": unbound && wrong, "不带通道绑定": unbound && !wrong, "": !unbound && !wrong}
		if !got[want] {
			t.Errorf("%s: unbound=%t wrong=%t", policy, unbound, wrong)
		}
		server.Close()
	}
}

func TestADAuthenticateRequiresChallenge(t *testing.T) {
	factory := func(_ string, binding []byte) (adHandshake, error) { return fakeHandshake{binding}, nil }
	for _, status := range []int{http.StatusFound, http.StatusForbidden, http.StatusOK} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		if ok, err := adAuthenticate(adProbeClient(true), server.URL, "NTLM", "HTTP/x", nil, factory); ok || err == nil {
			t.Errorf("%d: %t %v", status, ok, err)
		}
		server.Close()
	}
}

func TestADAuthChallenges(t *testing.T) {
	header := http.Header{}
	header.Add("Www-Authenticate", "negotiate, ntlm")
	header.Add("Www-Authenticate", `basic realm="a, b"`)
	header.Add("Www-Authenticate", "Ntlm dHlwZTI=")
	want := []adAuthChallenge{{"Negotiate", ""}, {"NTLM", ""}, {"Basic", `realm="a`}, {"NTLM", "dHlwZTI="}}
	if got := adAuthChallenges(header); !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}

func TestADProbeFindings(t *testing.T) {
	var binding []byte
	server := httptest.NewServer(fakeNTLM("None", &binding))
	defer server.Close()
	targets := []adProbeTarget{{url: server.URL + "/certsrv/", name: "CA"}}
	factory := func(_ string, binding []byte) (adHandshake, error) { return fakeHandshake{binding}, nil }
	remote := func(string) bool { return false }
	items, state, count, _ := adProbeFindings(targets, factory, remote)
	if state != model.SourceRead || count != 1 || len(items) != 1 || items[0].RiskLevel != "high" ||
		!strings.Contains(strings.Join(items[0].RiskReasons, ""), "已用当前账户完成 NTLM 认证") {
		t.Fatalf("%v %d %+v", state, count, items)
	}
	// 无监听端口：约定路径不算未读取，公布的端点要如实报告。
	closed := "http://127.0.0.1:1/certsrv/"
	if _, state, _, _ = adProbeFindings([]adProbeTarget{{url: closed, guessed: true}}, nil, remote); state != model.SourceNotFound {
		t.Errorf("guessed: %v", state)
	}
	if _, state, _, _ = adProbeFindings([]adProbeTarget{{url: closed}}, nil, remote); state != model.SourceMissingDep {
		t.Errorf("published: %v", state)
	}
	// 配置错误的应用返回 500，不能记为已读。
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }))
	defer broken.Close()
	if _, state, _, detail := adProbeFindings([]adProbeTarget{{url: broken.URL + "/certsrv/"}}, nil, remote); state != model.SourceMissingDep || !strings.Contains(detail, "HTTP 500") {
		t.Errorf("broken: %v %s", state, detail)
	}
}

func TestADProbeTargets(t *testing.T) {
	targets := adProbeTargets([]byte(`{"DC":true,"Services":[
		{"Name":"CA","DNSHostName":"ca.corp.test","ProbeURLs":["https://ca.corp.test/x/service.svc"]},
		{"Name":"site","LocalIIS":true,"ProbeURLs":["http://ca.corp.test:80/certsrv/","file:///c:/x"]}]}`))
	var got []string
	for _, target := range targets {
		got = append(got, target.url)
	}
	want := "https://ca.corp.test/x/service.svc http://ca.corp.test/certsrv/ https://ca.corp.test/certsrv/"
	if strings.Join(got, " ") != want {
		t.Fatalf("%v", got)
	}
}
