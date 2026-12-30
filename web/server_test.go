package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"guardian/action"
	"guardian/ioc"
	"guardian/model"
)

func TestAIReportRequiresPOSTAndRejectsCrossSite(t *testing.T) {
	h := NewServer().Handler()
	for _, format := range []string{"ai", "ai-html", "ai-json"} {
		t.Run(format, func(t *testing.T) {
			path := "/report?format=" + format
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
			if rr.Code != http.StatusMethodNotAllowed || rr.Header().Get("Allow") != http.MethodPost {
				t.Fatalf("GET: status = %d, Allow = %q", rr.Code, rr.Header().Get("Allow"))
			}
			req := httptest.NewRequest(http.MethodPost, path, nil)
			req.Header.Set("Sec-Fetch-Site", "cross-site")
			rr = httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			if rr.Code != http.StatusForbidden {
				t.Fatalf("cross-site POST: status = %d, want 403", rr.Code)
			}
		})
	}
}

func TestAIReportIgnoresQueryEndpointOverrides(t *testing.T) {
	var calls atomic.Int32
	configured := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer test-key" || r.URL.Path != "/configured" {
			t.Error("request did not use the configured endpoint and credentials")
		}
		var body struct{ Model string }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Model != "requested-model" {
			t.Errorf("AI model = %q, decode error = %v", body.Model, err)
		}
		_, _ = w.Write([]byte(`{"output_text":"test"}`))
	}))
	defer configured.Close()
	var overrideCalls atomic.Int32
	override := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		overrideCalls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer override.Close()
	t.Setenv("GUARDIAN_AI_ENDPOINT", configured.URL+"/configured")
	t.Setenv("GUARDIAN_AI_KEY", "test-key")
	s := NewServer()
	s.hasLast = true
	h := s.Handler()
	for _, param := range []string{"aiBaseURL", "aiEndpoint"} {
		t.Run(param, func(t *testing.T) {
			q := url.Values{"format": {"ai-json"}, "aiModel": {"requested-model"}, param: {override.URL}}
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/report?"+q.Encode(), nil))
			if rr.Code != http.StatusOK {
				t.Fatalf("POST: status = %d, want 200", rr.Code)
			}
		})
	}
	if calls.Load() != 2 || overrideCalls.Load() != 0 {
		t.Errorf("configured calls = %d, override calls = %d; want 2 and 0", calls.Load(), overrideCalls.Load())
	}
}

func TestDashboardAIReportFormPreservesOptionsAndAuth(t *testing.T) {
	s := NewServer()
	s.SetAuthToken("test-token")
	s.hasLast = true
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/?token=test-token&aiModel=model%2Bv2&aiEndpoint=ignored&includeSensitive=1", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("dashboard status = %d", rr.Code)
	}
	for _, want := range []string{
		`<form method="post" action="/report?aiModel=model%2Bv2&amp;format=ai"`,
		`formaction="/report?aiModel=model%2Bv2&amp;format=ai-json"`,
	} {
		if !strings.Contains(rr.Body.String(), want) {
			t.Errorf("AI form missing %s", want)
		}
	}
	for _, forbidden := range []string{"aiEndpoint=", "test-token", "includeSensitive="} {
		if strings.Contains(rr.Body.String(), forbidden) {
			t.Errorf("dashboard unexpectedly embedded %q", forbidden)
		}
	}
	cookies := rr.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "guardian_token" || cookies[0].Value != "test-token" {
		t.Fatal("dashboard did not set the auth cookie for subsequent form submissions")
	}
}

func TestDashboardOffersWebBanOnlyForKnownClient(t *testing.T) {
	s := NewServer()
	s.hasLast = true
	s.last.WebLogs = []model.WebLogItem{{RiskLevel: model.RiskHigh}, {ClientIP: "192.0.2.7", RiskLevel: model.RiskHigh}}
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("dashboard status = %d", rr.Code)
	}
	body := rr.Body.String()
	if strings.Contains(body, `name="ip" value=""`) || !strings.Contains(body, `name="ip" value="192.0.2.7"`) {
		t.Fatal("dashboard offered the wrong Web client ban actions")
	}
}

func TestAuthMiddlewareRequiresToken(t *testing.T) {
	s := NewServer()
	s.SetAuthToken("secret")

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	s.Handler().ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rr.Code, http.StatusUnauthorized)
	}
	if !strings.Contains(rr.Body.String(), "token required") {
		t.Fatalf("body %q does not mention token requirement", rr.Body.String())
	}
}

func TestAuthMiddlewareAcceptsQueryTokenAndSetsCookie(t *testing.T) {
	s := NewServer()
	s.SetAuthToken("secret")

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/status?token=secret", nil)
	s.Handler().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rr.Code, http.StatusOK)
	}
	cookie := rr.Result().Cookies()
	if len(cookie) != 1 || cookie[0].Name != "guardian_token" || cookie[0].Value != "secret" {
		t.Fatalf("cookies = %#v, want guardian_token=secret", cookie)
	}
}

func TestAuthMiddlewareAcceptsCookie(t *testing.T) {
	s := NewServer()
	s.SetAuthToken("secret")

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.AddCookie(&http.Cookie{Name: "guardian_token", Value: "secret"})
	s.Handler().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rr.Code, http.StatusOK)
	}
}

func TestAuthMiddlewareDisabled(t *testing.T) {
	s := NewServer()

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	s.Handler().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rr.Code, http.StatusOK)
	}
}

// 仪表盘模板是一段近 800 行的字符串常量，解析错误在 init 就会 panic，
// 但字段/方法引用错误要到渲染时才暴露。这里用合成结果真正渲染一遍兜住。
func TestDashboardRendersDisposalControls(t *testing.T) {
	s := NewServer()
	s.last = model.ScanResult{
		Host:     model.HostInfo{Hostname: "test-host", Platform: "windows"},
		ScanTime: "2026-08-12 00:00:00",
		Connections: []model.Connection{{
			Proto: "tcp", RemoteAddr: "203.0.113.9", RemotePort: 443,
			RiskLevel: model.RiskHigh, RiskReasons: []string{"公网外联"},
		}},
	}
	s.hasLast = true // 置位后 handleDashboard 直接渲染缓存，不会触发后台扫描

	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rr.Code, http.StatusOK)
	}
	body := rr.Body.String()
	// 每个危险动作都必须有配对的还原入口，否则误操作后只能手工敲命令回滚。
	for _, want := range []string{
		`action="/action/ban"`, `action="/action/unban"`,
		`action="/action/isolate"`, `action="/action/unisolate"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("仪表盘缺少 %s", want)
		}
	}
}

// 错误 token 必须被拒。原有测试只覆盖了「不带 token」，若 constantTimeEqual 被误改成
// strings.HasPrefix 之类的宽松比较，那些测试仍会全绿。
func TestAuthMiddlewareRejectsWrongToken(t *testing.T) {
	s := NewServer()
	s.SetAuthToken("secret")

	for _, bad := range []string{"wrong", "secre", "secretx", ""} {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/status?token="+bad, nil)
		s.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Errorf("token=%q -> %d, want %d", bad, rr.Code, http.StatusUnauthorized)
		}
	}
}

// 处置动作不可逆且工具以 root 运行，跨站提交必须被拒——否则操作员浏览器里任意挂马页面
// 都能向 127.0.0.1 提交表单打穿整机（前端 confirm() 拦不住跨站提交）。
func TestActionRoutesRejectCrossSitePOST(t *testing.T) {
	cases := []struct {
		name    string
		headers map[string]string
		want    int
	}{
		{"Sec-Fetch-Site 跨站", map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"Sec-Fetch-Site 同站不同源", map[string]string{"Sec-Fetch-Site": "same-site"}, http.StatusForbidden},
		{"Origin 不匹配", map[string]string{"Origin": "http://evil.example"}, http.StatusForbidden},
		{"Sec-Fetch-Site 同源", map[string]string{"Sec-Fetch-Site": "same-origin"}, http.StatusSeeOther},
		{"地址栏直接访问", map[string]string{"Sec-Fetch-Site": "none"}, http.StatusSeeOther},
		{"Origin 匹配", map[string]string{"Origin": "http://example.com"}, http.StatusSeeOther},
		// 无来源头 = 非浏览器发起（curl/脚本）。CSRF 依赖浏览器自动带凭据，命令行没这问题，
		// 而应急现场经常要用 curl 驱动处置，不能一刀切拦掉。
		{"无来源头(curl)", nil, http.StatusSeeOther},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := NewServer()
			// 用 unisolate（解除隔离）：即使护栏失效被真执行，也只是尝试恢复防火墙而非切断网络。
			req := httptest.NewRequest(http.MethodPost, "/action/unisolate", nil)
			req.Host = "example.com"
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rr := httptest.NewRecorder()
			s.Handler().ServeHTTP(rr, req)
			if rr.Code != tc.want {
				t.Errorf("status = %d, want %d", rr.Code, tc.want)
			}
		})
	}
}

// 全量扫描是重活，不能让 GET 触发：一个 <img src="/scan?days=3650"> 就是一次 DoS。
func TestScanRoutesRejectGET(t *testing.T) {
	s := NewServer()
	for _, path := range []string{"/scan?days=3650", "/scan/timeline?days=3650"} {
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
		if rr.Code != http.StatusSeeOther {
			t.Errorf("GET %s = %d, want %d", path, rr.Code, http.StatusSeeOther)
		}
		// 更重要的是没有真的把 scanDays 改掉。
		s.mu.Lock()
		days := s.scanDays
		s.mu.Unlock()
		if days != 0 {
			t.Errorf("GET %s 改动了 scanDays = %d, want 0", path, days)
		}
	}
}

// 隔离会移走并删除原文件。只允许隔离扫描结果里出现过的路径，否则任意路径都可被破坏。
func TestQuarantinePathWhitelist(t *testing.T) {
	s := NewServer()
	s.last = model.ScanResult{
		Processes:    []model.ProcessInfo{{Exe: "/tmp/evil.elf"}},
		FileTimeline: []model.FileTimelineItem{{Path: "/var/www/html/shell.php"}},
		RuleHits:     []model.RuleHitItem{{Path: "/dev/shm/miner"}},
	}
	s.hasLast = true

	allowed := []string{
		"/tmp/evil.elf",
		"/var/www/html/shell.php",
		"/dev/shm/miner",
		"/var/www/html/../html/shell.php", // Clean 后等价，应放行
	}
	for _, p := range allowed {
		if err := s.checkQuarantinePath(p); err != nil {
			t.Errorf("checkQuarantinePath(%q) = %v, want nil", p, err)
		}
	}

	// 这些都在 action 侧硬编码黑名单之外，白名单是唯一防线。
	denied := []string{
		"/etc/ssh/sshd_config",
		"/boot/vmlinuz-6.1.0",
		"/var/lib/mysql/ibdata1",
		"/home/user/.ssh/id_rsa",
		"",
	}
	for _, p := range denied {
		if err := s.checkQuarantinePath(p); err == nil {
			t.Errorf("checkQuarantinePath(%q) = nil, 本应拒绝", p)
		}
	}
}

func TestQuarantineRejectedBeforeAnyScan(t *testing.T) {
	s := NewServer() // hasLast=false
	if err := s.checkQuarantinePath("/tmp/x"); err == nil {
		t.Fatal("无扫描结果时应拒绝隔离，实际放行")
	}
}

// 回归测试：后台扫描 goroutine 在锁外 range IOC 集合的 map，而 /feed 会并入新特征。
// 若 /feed 就地 Merge 同一批 map（修复前的写法），这里会直接 fatal error 打挂进程
// ——recover 捕不住，应急工具在现场崩掉。copy-on-write 后旧集合只被读，安全。
//
// 这里精确复现 handleFeed 与 startScan 的取用方式，但不触发真实扫描（那要跑几分钟）。
func TestIOCFeedMergeDoesNotRaceWithScan(t *testing.T) {
	s := NewServer()
	s.SetIOC(ioc.Parse("1.2.3.4\nevil.example\nabcdef1234567890abcdef1234567890\n"))

	var readers, writers sync.WaitGroup
	stop := make(chan struct{})

	// 读侧：模拟 startScan —— 锁内取集合，锁外长时间比对。
	readers.Add(1)
	go func() {
		defer readers.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			s.mu.Lock()
			set := s.iocSet
			s.mu.Unlock()
			res := model.ScanResult{
				Connections: []model.Connection{{RemoteAddr: "1.2.3.4"}},
				Processes:   []model.ProcessInfo{{Exe: "/tmp/a", Cmdline: "curl evil.example"}},
			}
			ioc.Annotate(&res, set)
		}
	}()

	// 写侧：模拟 handleFeed 的 copy-on-write 并入。
	writers.Add(1)
	go func() {
		defer writers.Done()
		for i := 0; i < 300; i++ {
			parsed := ioc.Parse("10.0.0.1\nnew-c2.example\n")
			s.mu.Lock()
			merged := s.iocSet.Clone()
			merged.Merge(parsed)
			s.iocSet = merged
			s.mu.Unlock()
		}
	}()

	writers.Wait() // 先等写侧跑完
	close(stop)    // 再让读侧退出，否则 Wait 永久阻塞
	readers.Wait()
}

func TestActionRoutesRejectGET(t *testing.T) {
	s := NewServer()
	// GET 不应执行任何处置动作，只重定向回首页；若返回 404 说明路由压根没注册。
	for _, path := range []string{"/action/ban", "/action/unban", "/action/isolate", "/action/unisolate"} {
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
		if rr.Code != http.StatusSeeOther {
			t.Errorf("GET %s = %d, want %d", path, rr.Code, http.StatusSeeOther)
		}
	}
}

func TestAuditTargetExcludesToken(t *testing.T) {
	form := url.Values{}
	form.Set("token", "s3cret-access-token")
	form.Set("ip", "203.0.113.7")
	form.Set("user", "hacker")
	r := httptest.NewRequest(http.MethodPost, "/action/ban?token=s3cret-access-token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	got := auditTarget(r)
	// 访问 token 是长期有效的凭据，写进审计日志等于把口令落盘；日志本身还可能被打包外发。
	if strings.Contains(got, "s3cret-access-token") || strings.Contains(got, "token") {
		t.Fatalf("审计记录里泄漏了访问 token: %q", got)
	}
	if got != "ip=203.0.113.7 user=hacker" {
		t.Errorf("处置参数应按键名有序拼接，got %q", got)
	}
}

func TestAuditTargetTruncatesOverlongValue(t *testing.T) {
	form := url.Values{}
	form.Set("path", strings.Repeat("A", 900))
	r := httptest.NewRequest(http.MethodPost, "/action/quarantine", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	got := auditTarget(r)
	if len(got) > 600 {
		t.Errorf("超长参数未截断，单条审计记录会被撑爆: len=%d", len(got))
	}
	if !strings.Contains(got, "截断") {
		t.Errorf("截断了但没标注，读日志的人会以为这就是完整路径: %q", got)
	}
}

func TestClientIPStripsPort(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/action/isolate", nil)
	r.RemoteAddr = "127.0.0.1:54321"
	// 伪造的转发头不能影响结论：本工具只监听回环，这个头只可能来自客户端自己。
	r.Header.Set("X-Forwarded-For", "8.8.8.8")
	if got := clientIP(r); got != "127.0.0.1" {
		t.Errorf("clientIP = %q, want 127.0.0.1", got)
	}
}

// 处置动作走完整 HTTP 链路后必须落下审计记录，并且能在仪表盘上看到。
// 只测 action.Do 不够：审计是在 actionHandler 这一层挂的，接线断了单元测试照样全绿。
func TestActionLeavesAuditTrailAndRendersIt(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("USERPROFILE", dir) // Windows 的 os.UserHomeDir
	t.Setenv("HOME", dir)        // 其余平台

	s := NewServer()
	s.last = model.ScanResult{Host: model.HostInfo{Hostname: "test-host"}, ScanTime: "2026-08-12 00:00:00"}
	s.hasLast = true

	// 故意用非法 IP：动作必然失败，但审计要记下「有人尝试过封禁」——失败的尝试同样是证据。
	form := url.Values{}
	form.Set("ip", "not-an-ip")
	req := httptest.NewRequest(http.MethodPost, "/action/ban", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin") // 过 CSRF 闸
	req.RemoteAddr = "127.0.0.1:51234"
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("处置请求 status = %d, want %d", rr.Code, http.StatusSeeOther)
	}

	entries, err := action.ReadAudit(0)
	if err != nil {
		t.Fatalf("ReadAudit: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("处置动作未留痕，want 1 条审计记录 got %d", len(entries))
	}
	e := entries[0]
	if e.Action != "封禁 IP" || e.Target != "ip=not-an-ip" {
		t.Errorf("审计记录内容不对: action=%q target=%q", e.Action, e.Target)
	}
	if e.Origin != "web 127.0.0.1" {
		t.Errorf("未记录发起来源，事后分不清是谁操作的: origin=%q", e.Origin)
	}
	if e.OK {
		t.Error("失败的处置被记成了成功")
	}

	// 落盘之后还要在界面上看得见：只写文件使用者不会主动去翻 ~/.guardian。
	rr2 := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr2, httptest.NewRequest(http.MethodGet, "/", nil))
	body := rr2.Body.String()
	for _, want := range []string{`data-tab="audit"`, "封禁 IP", "ip=not-an-ip", "web 127.0.0.1"} {
		if !strings.Contains(body, want) {
			t.Errorf("仪表盘处置记录里缺少 %q", want)
		}
	}
}
