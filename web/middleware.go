package web

import (
	"crypto/subtle"
	"net/http"
	"net/url"
	"strings"
)

// csrfGuard 阻断跨站发起的写请求（CSRF）。
//
// 处置动作（杀进程 / 删账号 / 整机网络隔离）不可逆，而工具通常以 root/管理员运行。
// 默认只监听回环并不构成防护：回环不是可信边界，操作员浏览器里打开的任意页面都能向
// 127.0.0.1 提交跨站表单，前端的 confirm() 是纯客户端的、完全绕不住。
//
// 判定依据是浏览器自带的来源标记，不需要在每个表单里塞 token：
//   - Sec-Fetch-Site：现代浏览器对同源提交必带。same-origin / none（地址栏直接访问、
//     书签）放行；cross-site / same-site 拒绝——不同端口或子域同样不可信。
//   - 回退到 Origin：与请求 Host 比对，覆盖不发 Sec-Fetch-Site 的旧浏览器。
//   - 两个头都没有：不是浏览器发起（curl / 脚本 / SSH 端口转发下的自动化）。放行，
//     因为它们仍需过 token 校验，而 CSRF 本质上依赖浏览器自动携带凭据——命令行调用
//     不存在这个问题。应急现场经常要用 curl 驱动处置，这里不能一刀切拦掉。
func csrfGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isStateChanging(r) && crossSiteRequest(r) {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "拒绝跨站请求：Guardian 的写操作只接受同源提交", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// isStateChanging 判断请求是否会改变状态（写操作）。所有写端点都是 POST。
func isStateChanging(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

// crossSiteRequest 判断请求是否由跨站上下文发起。
func crossSiteRequest(r *http.Request) bool {
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))) {
	case "same-origin", "none":
		return false
	case "cross-site", "same-site":
		return true
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return false // 无来源标记：非浏览器发起，见 csrfGuard 说明
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return true
	}
	return !strings.EqualFold(u.Host, r.Host)
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := s.currentAuthToken()
		if token == "" || requestHasToken(r, token) {
			if token != "" && r.URL.Query().Get("token") != "" {
				http.SetCookie(w, &http.Cookie{
					Name:     "guardian_token",
					Value:    token,
					Path:     "/",
					HttpOnly: true,
					Secure:   r.TLS != nil,
					SameSite: http.SameSiteLaxMode,
					MaxAge:   12 * 60 * 60,
				})
			}
			next.ServeHTTP(w, r)
			return
		}
		writeAuthRequired(w, r)
	})
}

func (s *Server) currentAuthToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authToken
}

func requestHasToken(r *http.Request, token string) bool {
	candidates := []string{
		r.URL.Query().Get("token"),
		r.Header.Get("X-Guardian-Token"),
		strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "),
	}
	if c, err := r.Cookie("guardian_token"); err == nil {
		candidates = append(candidates, c.Value)
	}
	for _, got := range candidates {
		if constantTimeEqual(strings.TrimSpace(got), token) {
			return true
		}
	}
	return false
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func writeAuthRequired(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"guardian token required"}`))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(authHTML))
}

const authHTML = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Guardian · 访问验证</title>
<style>body{background:#0f121c;color:#e6e9f0;font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;display:flex;height:100vh;margin:0;align-items:center;justify-content:center}
.box{width:min(420px,calc(100vw - 32px));background:#161b29;border:1px solid #2a3147;border-radius:10px;padding:24px;box-shadow:0 18px 60px rgba(0,0,0,.28)}
h1{font-size:20px;margin:0 0 8px}p{color:#94a3b8;line-height:1.6;margin:0 0 18px}input{width:100%;background:#0f121c;color:#e6e9f0;border:1px solid #2a3147;border-radius:8px;padding:10px 12px;font-size:14px}button{margin-top:12px;width:100%;background:#38bdf8;color:#06121c;border:0;border-radius:8px;padding:10px 12px;font-weight:700;cursor:pointer}</style></head>
<body><form class="box" method="get" action="/"><h1>需要访问 Token</h1><p>这个 Guardian Web 端已开启外部访问保护。请输入启动时终端输出的 token。</p><input name="token" type="password" autocomplete="off" autofocus><button type="submit">进入</button></form></body></html>`
