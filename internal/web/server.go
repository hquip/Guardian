// Package web 提供 Guardian 的纯 Go Web 端：用 net/http + html/template 渲染
// 与桌面端一致的暗色应急仪表盘，无 CGO、单文件、可在无图形界面的服务器上通过
// `guardian -serve` 启动，再用浏览器（或 SSH 端口转发）访问。
//
// 扫描在后台 goroutine 异步执行（首屏不阻塞）；处置动作（结束进程 / 隔离文件 /
// 封禁 IP / 禁用·删除账号 / 删除服务·计划任务）通过 POST + 前端 confirm 二次确认。
package web

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"guardian/internal/action"
	"guardian/internal/ai"
	"guardian/internal/collector"
	"guardian/internal/feed"
	"guardian/internal/ioc"
	"guardian/internal/recovery"
	"guardian/internal/report"
)

// Server 持有一次扫描的缓存、扫描状态与已导入的 IOC。
type Server struct {
	mu            sync.Mutex
	scanMu        sync.Mutex // 串行化实际扫描：避免并发 ScanAll 互相争用（如同时 Get-WinEvent 读事件日志服务导致漏数据）
	scanAll       func(collector.ScanOptions) collector.ScanResult
	scanOptions   collector.ScanOptions
	iocSet        ioc.Set
	allowSet      ioc.Set
	last          collector.ScanResult
	prev          collector.ScanResult
	hasLast       bool
	hasPrev       bool
	authToken     string
	scanning      bool
	scanDays      int  // 采集回溯天数，0 = 跟随 collector 的默认值；由 /scan?days=N 设置（不复述天数，那个默认值只有 normDays 一个出处）
	rescanPending bool // 扫描进行中又收到新扫描请求 → 当前扫描结束后再扫一次（采用最新 scanDays）
	scanSeq       int  // 每完成一次扫描自增；前端据此判断"触发之后是否有新结果"
	// abortReq 用户按下「停止扫描」。
	//
	// 与 collector.AbortScan() 各管一段，缺一不可：那边管「正在跑的这次扫描别再启动
	// 新片段」，这边管「本进程别再自动开下一次扫描」。只调 AbortScan 的话，被中断的
	// 那次一结束，startScan 的循环立刻转下一轮，而下一轮开头的 resetAbort() 会把中断
	// 状态抹掉——用户看到的是扫描停了半秒又从头开始，再点一次同样无效。
	abortReq bool
}

// NewServer 创建一个 Web 服务实例。
func NewServer() *Server { return &Server{scanAll: collector.ScanAllWith} }

// SetScanOptions 设置 Web 扫描使用的采集选项。
func (s *Server) SetScanOptions(opt collector.ScanOptions) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scanOptions = opt
	s.scanDays = opt.TimelineDays
}

// SetAuthToken 开启 Web 访问 token 校验。空 token 表示不启用校验。
func (s *Server) SetAuthToken(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.authToken = strings.TrimSpace(token)
}

// SetIOCText 预置威胁情报（命令行 -ioc 配合 -serve 启动时使用）。
func (s *Server) SetIOCText(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(text) == "" {
		s.iocSet = ioc.Set{}
	} else {
		s.iocSet = ioc.Parse(text)
	}
	s.hasLast = false
}

// SetIOC 直接设置 IOC 集合（命令行合并「文件 + 远程情报源」后传入）。
func (s *Server) SetIOC(set ioc.Set) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.iocSet = set
	s.hasLast = false
}

// SetAllowText 设置白名单基线（命中项扫描后降级为正常，压制已知良性误报）。
func (s *Server) SetAllowText(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(text) == "" {
		s.allowSet = ioc.Set{}
	} else {
		s.allowSet = ioc.Parse(text)
	}
	s.hasLast = false
}

// Handler 返回注册好路由的 http.Handler。
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleDashboard)
	mux.HandleFunc("/scan", s.handleScan)
	mux.HandleFunc("/scan/timeline", s.handleTimelineRescan)
	mux.HandleFunc("/scan/abort", s.handleAbort)
	mux.HandleFunc("/ioc", s.handleIOC)
	mux.HandleFunc("/allow", s.handleAllow)
	mux.HandleFunc("/rules", s.handleRules)
	mux.HandleFunc("/feed", s.handleFeed)
	mux.HandleFunc("/report", s.handleReport)
	mux.HandleFunc("/api/scan.json", s.handleScanJSON)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/timeline.json", s.handleTimelineJSON)
	mux.HandleFunc("/api/filetimeline.json", s.handleFileTimelineJSON)
	mux.HandleFunc("/api/eventlog.json", s.handleEventLogJSON)
	mux.HandleFunc("/api/weblog.json", s.handleWebLogJSON)
	mux.HandleFunc("/action/kill", s.actionHandler("结束进程", func(r *http.Request) error {
		pid, err := strconv.Atoi(r.FormValue("pid"))
		if err != nil {
			return fmt.Errorf("非法 PID")
		}
		return action.KillProcess(int32(pid))
	}))
	mux.HandleFunc("/action/quarantine", s.actionHandler("隔离文件", func(r *http.Request) error {
		path := r.FormValue("path")
		if err := s.checkQuarantinePath(path); err != nil {
			return err
		}
		_, err := action.QuarantineFile(path)
		return err
	}))
	mux.HandleFunc("/action/jcmd-dump", s.handleJcmdDump)
	mux.HandleFunc("/action/ban", s.actionHandler("封禁 IP", func(r *http.Request) error {
		return action.BanIP(r.FormValue("ip"))
	}))
	mux.HandleFunc("/action/unban", s.actionHandler("解封 IP", func(r *http.Request) error {
		return action.UnbanIP(r.FormValue("ip"))
	}))
	mux.HandleFunc("/action/disable", s.actionHandler("禁用账号", func(r *http.Request) error {
		return action.DisableAccount(r.FormValue("user"))
	}))
	mux.HandleFunc("/action/enable", s.actionHandler("启用账号", func(r *http.Request) error {
		return action.EnableAccount(r.FormValue("user"))
	}))
	mux.HandleFunc("/action/isolate", s.actionHandler("网络隔离", func(r *http.Request) error {
		return action.IsolateHost()
	}))
	mux.HandleFunc("/action/unisolate", s.actionHandler("解除隔离", func(r *http.Request) error {
		return action.UnisolateHost()
	}))
	mux.HandleFunc("/action/del-account", s.actionHandler("删除账号", func(r *http.Request) error {
		return action.DeleteAccount(r.FormValue("user"))
	}))
	mux.HandleFunc("/action/del-service", s.actionHandler("删除服务", func(r *http.Request) error {
		return action.DeleteService(r.FormValue("name"))
	}))
	mux.HandleFunc("/action/del-task", s.actionHandler("删除计划任务", func(r *http.Request) error {
		return action.DeleteScheduledTask(r.FormValue("name"))
	}))
	return s.authMiddleware(csrfGuard(mux))
}

// checkQuarantinePath 只允许隔离本次扫描结果里实际出现过的路径。
//
// 隔离会把文件移走并删除原件。此前这里把 form 参数直接透传给 action.QuarantineFile，
// 唯一兜底是 action 侧一份十来项的硬编码黑名单——SECURITY hive、/boot/vmlinuz-*、
// sshd_config、业务数据库、证书私钥全在黑名单外。改成白名单：界面上能点「隔离」的路径
// 必然来自扫描结果，正常用法不受影响，而任意路径篡改面整体消失。
func (s *Server) checkQuarantinePath(path string) error {
	p := normQuarantinePath(path)
	if p == "" {
		return fmt.Errorf("路径为空")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasLast {
		return fmt.Errorf("尚无扫描结果，无法校验路径；请先完成一次扫描再隔离")
	}
	if !quarantineCandidates(&s.last)[p] {
		return fmt.Errorf("拒绝隔离 %s：该路径不在本次扫描结果中（只允许隔离扫描发现的文件）", path)
	}
	return nil
}

// quarantineCandidates 收集扫描结果里出现过的文件路径，即允许被隔离的集合。
// 覆盖界面上所有带「隔离」按钮的维度：进程镜像、持久化项、文件时间线、规则命中、
// 中间件内存马宿主、完整性异常。
func quarantineCandidates(res *collector.ScanResult) map[string]bool {
	set := make(map[string]bool, len(res.FileTimeline)+len(res.Processes)+len(res.Persistence))
	add := func(p string) {
		if n := normQuarantinePath(p); n != "" {
			set[n] = true
		}
	}
	for _, p := range res.Processes {
		add(p.Exe)
	}
	for _, p := range res.Persistence {
		add(p.Command) // Webshell、SUID/SGID、启动文件夹等类别的 Command 就是文件路径
		add(p.Location)
	}
	for _, f := range res.FileTimeline {
		add(f.Path)
	}
	for _, h := range res.RuleHits {
		add(h.Path)
	}
	for _, m := range res.MemShell {
		add(m.Exe)
	}
	for _, it := range res.Integrity {
		add(it.Path)
	}
	return set
}

func (s *Server) handleJcmdDump(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "只接受 POST", http.StatusMethodNotAllowed)
		return
	}
	pid, err := strconv.ParseInt(r.FormValue("pid"), 10, 32)
	if err != nil || pid <= 0 {
		http.Error(w, "非法 JVM PID", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	var selected collector.MemShellItem
	if s.hasLast {
		for _, item := range s.last.MemShell {
			if item.PID == int32(pid) && collector.IsJVMProc(item.Name) {
				selected = item
				break
			}
		}
	}
	s.mu.Unlock()
	if selected.PID == 0 {
		http.Error(w, "该 PID 不在最近一次内存马扫描的 JVM 进程中", http.StatusNotFound)
		return
	}
	snapshot, err := collector.CollectJVMSnapshotContext(r.Context(), selected.PID, selected.Exe)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="jcmd-%d.txt"`, pid))
	fmt.Fprint(w, snapshot)
}

// normQuarantinePath 归一化路径以便比较：统一为正斜杠并 Clean；Windows 下大小写不敏感。
// 比较的两侧都过这个函数，因此不依赖 filepath 的平台差异。
func normQuarantinePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = filepath.ToSlash(filepath.Clean(p))
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
	}
	return p
}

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

// Run 在 addr 上启动 HTTP 服务（阻塞）。
func (s *Server) Run(addr string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		// /report 与 /api/scan.json 首次访问会同步跑一次全量扫描（全盘文件时间线 + 内存马 +
		// YARA），大机器上远超两分钟；超时太短会让客户端拿到被截断的报告。
		WriteTimeout: 30 * time.Minute,
		IdleTimeout:  120 * time.Second,
	}
	return srv.ListenAndServe()
}

// startScan 在后台 goroutine 异步执行一次扫描（已在扫描则忽略）。
func (s *Server) startScan() {
	s.mu.Lock()
	if s.scanning {
		s.rescanPending = true // 当前扫描结束后再按最新 scanDays 扫一次
		// 用户先按停止、又按重新扫描时，最新的意图才算数。不清的话这次请求会被
		// 下面循环开头的 abortReq 检查一起吃掉，按钮点了没反应。
		s.abortReq = false
		s.mu.Unlock()
		return
	}
	s.scanning = true
	s.mu.Unlock()

	go func() {
		s.scanMu.Lock()
		defer s.scanMu.Unlock()
		for {
			s.mu.Lock()
			// 抢 scanMu 可能等很久（/report 的同步扫描正持着它，那是分钟级的），
			// 这期间用户完全可能已经按了停止。不在这里查的话，那一下只打断了前一个
			// 持锁的扫描，排队的这次照跑不误——而它开头的 resetAbort() 会清掉中断
			// 状态，于是用户再按停止也停不住刚刚自己启动起来的这一轮。
			if s.abortReq {
				s.abortReq = false
				s.rescanPending = false
				s.scanning = false
				s.mu.Unlock()
				return
			}
			set := s.iocSet
			allow := s.allowSet
			opt := s.scanOptions
			opt.TimelineDays = s.scanDays
			s.rescanPending = false
			s.mu.Unlock()

			res := s.scanAll(opt)
			if !set.Empty() {
				ioc.Annotate(&res, set)
			}
			if !allow.Empty() {
				ioc.ApplyWhitelist(&res, allow)
			}

			s.mu.Lock()
			if s.hasLast {
				s.prev, s.hasPrev = s.last, true
			}
			s.last, s.hasLast = res, true
			s.scanSeq++
			pending := s.rescanPending
			// 中断意图到此消费完毕。留着它，下一次「重新扫描」会在循环开头被误判成
			// 待中断而直接退出，且那时页面上什么提示都没有。
			s.abortReq = false
			if !pending {
				s.scanning = false
			}
			s.mu.Unlock()
			if !pending {
				break // 无待处理重扫请求 → 结束；否则用最新 scanDays 再扫一轮
			}
		}
	}()
}

// startTimelineRescan 仅重采按天数过滤的三个维度（文件时间线 / 日志审计 / Web 访问日志）
// 并重建攻击时间线与覆盖清单，其余维度沿用上次完整扫描结果。
//
// 「近N天」专用快速路径：不重跑进程 CPU 采样、内存马、YARA、包管理器校验这些与天数
// 无关的慢项。原来这行注释写的是「不重跑……事件日志等慢项」，而代码一直在重采事件
// 日志——一句和代码相反的注释比没有注释更贵：它会让下一个人据此认定日志维度的内容
// 与天数无关，从而找错方向。
func (s *Server) startTimelineRescan(days int) {
	s.mu.Lock()
	if s.scanning {
		s.rescanPending = true
		s.mu.Unlock()
		return
	}
	if !s.hasLast {
		s.mu.Unlock()
		s.startScan() // 尚无基线结果 → 退化为完整扫描
		return
	}
	s.scanning = true
	base := s.last
	set := s.iocSet
	allow := s.allowSet
	opt := s.scanOptions
	opt.TimelineDays = days
	s.mu.Unlock()

	go func() {
		s.scanMu.Lock()
		defer s.scanMu.Unlock()

		s.mu.Lock()
		// 与 startScan 循环开头同一条检查，理由也一样：抢 scanMu 可能等很久（/report 的
		// 同步扫描正持着它，那是分钟级的），这期间用户完全可能已经按了停止。不在这里查的
		// 话，RescanTimelineDims 开头的 resetAbort() 会把那一下清掉，用户眼看着自己刚停掉
		// 的扫描又跑了一轮，而再按一次也停不住。
		if s.abortReq {
			s.abortReq = false
			s.rescanPending = false
			s.scanning = false
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()

		res := base // 浅拷贝：仅替换按天数采集的那三个维度与派生字段，其余维度复用
		fresh := collector.RescanTimelineDims(opt)
		// 仅对新采集的这几维做 IOC/白名单标注（避免重复标注已注解的其它维度）
		if !set.Empty() || !allow.Empty() {
			tmp := collector.ScanResult{
				FileTimeline: fresh.FileTimeline,
				EventLogs:    fresh.EventLogs,
				WebLogs:      fresh.WebLogs,
			}
			if !set.Empty() {
				ioc.Annotate(&tmp, set)
			}
			if !allow.Empty() {
				ioc.ApplyWhitelist(&tmp, allow)
			}
			fresh.FileTimeline, fresh.EventLogs, fresh.WebLogs = tmp.FileTimeline, tmp.EventLogs, tmp.WebLogs
		}
		// 标注必须赶在这一步之前：它会重算统计与覆盖清单，而那两样要数的正是标注后的等级。
		collector.ApplyTimelineRescan(&res, fresh, opt)

		s.mu.Lock()
		s.prev, s.hasPrev = s.last, true
		s.last = res
		s.scanSeq++
		// rescanPending 只有 startScan 的循环会消费。若本次快速路径运行期间又来了扫描请求，
		// 这里不接手就再没人接手了——用户连点两下「近N天」，第二下会被永久丢弃。
		pending := s.rescanPending
		s.rescanPending = false
		s.abortReq = false
		s.scanning = false
		s.mu.Unlock()
		if pending {
			s.startScan()
		}
	}()
}

// ensureResult 同步保证有一份结果（供 /report、/api 等数据型请求使用）。
func (s *Server) ensureResult() collector.ScanResult {
	s.mu.Lock()
	if s.hasLast {
		res := s.last
		s.mu.Unlock()
		return res
	}
	s.mu.Unlock()

	// 串行化：若已有在途扫描（如启动时的后台扫描），先等它完成，避免并发 ScanAll 互相争用。
	s.scanMu.Lock()
	defer s.scanMu.Unlock()

	// 取得锁后再确认一次——在途扫描可能刚刚写好结果，可直接复用，无需重复扫描。
	s.mu.Lock()
	if s.hasLast {
		res := s.last
		s.mu.Unlock()
		return res
	}
	set := s.iocSet
	allow := s.allowSet
	opt := s.scanOptions
	opt.TimelineDays = s.scanDays
	s.scanning = true // 否则这段同步扫描期间 /api/status 会一直谎报空闲
	s.mu.Unlock()

	res := s.scanAll(opt)
	if !set.Empty() {
		ioc.Annotate(&res, set)
	}
	if !allow.Empty() {
		ioc.ApplyWhitelist(&res, allow)
	}
	s.mu.Lock()
	if s.hasLast {
		s.prev, s.hasPrev = s.last, true
	}
	s.last, s.hasLast = res, true
	// 与异步路径一样推进 seq：前端靠它判断"触发之后是否有新结果"，
	// 同步路径不推进的话，首次访问 /report 顺带跑完的这次扫描前端永远感知不到。
	s.scanSeq++
	pending := s.rescanPending
	s.rescanPending = false
	s.abortReq = false
	s.scanning = false
	s.mu.Unlock()
	if pending {
		s.startScan()
	}
	return res
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	scanning, hasLast, res := s.scanning, s.hasLast, s.last
	aborting := s.abortingLocked()
	scanDays := s.scanDays
	stats := s.iocSet.Stats()
	var diff collector.DiffReport
	if s.hasPrev {
		diff = collector.Diff(s.prev, res)
	}
	s.mu.Unlock()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if !hasLast {
		if !scanning {
			s.startScan()
		}
		_, _ = w.Write([]byte(scanningPage(aborting)))
		return
	}

	page := buildPage(res, stats)
	page.Diff = diff
	page.Scanning = scanning
	page.Aborting = aborting
	page.Days = scanDays
	q := r.URL.Query()
	page.Msg = q.Get("msg")
	page.Err = q.Get("err")
	options := make(url.Values)
	for _, key := range []string{"aiModel", "provider", "backupSource", "restoreTarget"} {
		if value := q.Get(key); value != "" {
			options.Set(key, value)
		}
	}
	options.Set("format", "ai")
	page.AIReportHTML = "/report?" + options.Encode()
	options.Set("format", "ai-json")
	page.AIReportJSON = "/report?" + options.Encode()
	if err := dashboardTmpl.Execute(w, page); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	// 强制 POST：全量扫描是重活（全盘文件时间线 + 内存马 + YARA）。允许 GET 触发的话，
	// 一个 <img src="/scan?days=3650"> 就能让机器满负荷跑十年跨度的扫描。前端用的是 POST 表单。
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	redirect := "/"
	// days：设置采集回溯天数，让攻击/文件时间线真正采集 N 天数据（0/缺省=跟随 collector 默认）。
	if v := strings.TrimSpace(r.FormValue("days")); v != "" {
		if d, err := strconv.Atoi(v); err == nil && d > 0 {
			d = collector.ClampTimelineDays(d)
			s.mu.Lock()
			s.scanDays = d
			s.mu.Unlock()
			redirect = "/?tab=timeline"
		}
	}
	s.startScan()
	// AJAX 模式：前端静默触发重扫（不跳页、不刷新），只回执状态，由前端轮询 /api/status。
	if r.URL.Query().Get("ajax") == "1" || r.FormValue("ajax") == "1" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
		return
	}
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

// handleTimelineRescan 快速路径：仅按 days 重采文件/攻击时间线（其余维度复用上次完整扫描）。
func (s *Server) handleTimelineRescan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { // 同 handleScan：不让 GET 触发重采，前端用 fetch POST
		http.Redirect(w, r, "/?tab=timeline", http.StatusSeeOther)
		return
	}
	s.mu.Lock()
	days := s.scanDays
	s.mu.Unlock()
	if v := strings.TrimSpace(r.FormValue("days")); v != "" {
		if d, err := strconv.Atoi(v); err == nil && d > 0 {
			d = collector.ClampTimelineDays(d)
			days = d
			s.mu.Lock()
			s.scanDays = d
			s.mu.Unlock()
		}
	}
	s.startTimelineRescan(days)
	if r.URL.Query().Get("ajax") == "1" || r.FormValue("ajax") == "1" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
		return
	}
	http.Redirect(w, r, "/?tab=timeline", http.StatusSeeOther)
}

// handleAbort 停止当前扫描：剩余采集片段不再启动，已采到的部分照常汇总成一份结果。
//
// 这是 Web 端唯一的止损出口。此前它只存在于 CLI 的 Ctrl+C 路径上，而 Web 端恰恰是
// 更容易卡住的那个：全盘 Webshell 扫描撞上大磁盘或断连的网络挂载点，页面就一直转，
// 没有取消、没有超时反馈，用户唯一的办法是去杀进程——那样丢掉的是已经跑完的十几个
// 维度，而不是卡住的那一个。
func (s *Server) handleAbort(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { // 同 handleScan：不让 GET 触发状态变更
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.mu.Lock()
	scanning := s.scanning
	if scanning {
		s.abortReq = true
		// 排队中的重扫必须一起取消，否则「停止」只是让扫描重新开始了一次。
		s.rescanPending = false
	}
	s.mu.Unlock()
	if scanning {
		collector.AbortScan()
	}

	if r.URL.Query().Get("ajax") == "1" || r.FormValue("ajax") == "1" {
		// 回执带上 scanning：用户点下去的那一刻扫描可能刚好自己跑完了，
		// 那样这一下什么也没中断，前端不该显示「正在停止…」。
		w.Header().Set("Content-Type", "application/json")
		b, _ := json.Marshal(struct {
			OK       bool `json:"ok"`
			Scanning bool `json:"scanning"`
		}{true, scanning})
		_, _ = w.Write(b)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// abortingLocked 报告「已请求停止、但扫描还没收尾」。调用方须持有 s.mu。
//
// 两个来源取或，因为它们覆盖的时间段不同，少一个界面上就会有一截空白：abortReq
// 从按下按钮起就为真，哪怕这次扫描还排在 scanMu 后面压根没开始；collector 那边
// 则要等 ScanAllWith 跑到 resetAbort 之后才认账。反过来在收尾时，是 startScan
// 先清掉 abortReq，而 collector 的通道要留到下一次扫描才重建。
//
// 与 s.scanning 取交是必须的：那个通道一旦 close 就一直是 close 状态，单看
// collector 会把上一次的中断读成这一次的，于是新扫描一开始就显示「正在停止」。
func (s *Server) abortingLocked() bool {
	return s.scanning && (s.abortReq || collector.ScanAborted())
}

// handleStatus 轻量、非阻塞地回报扫描状态（前端静默重扫时轮询用）。
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	st := struct {
		Scanning bool `json:"scanning"`
		Days     int  `json:"days"`
		HasLast  bool `json:"hasLast"`
		Seq      int  `json:"seq"`
		// Aborting 已请求停止、但扫描还没收尾。前端靠它把按钮换成「正在停止…」——
		// 中断到结果落地之间有十几秒，这段时间界面若毫无变化，用户会认定按钮坏了。
		Aborting bool `json:"aborting"`
	}{s.scanning, s.scanDays, s.hasLast, s.scanSeq, s.abortingLocked()}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	b, _ := json.Marshal(st)
	_, _ = w.Write(b)
}

// handleTimelineJSON 只返回当前攻击时间线事件（供前端就地重建表格，无需整页刷新）。
func (s *Server) handleTimelineJSON(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	tl := s.last.Timeline
	days := s.scanDays
	s.mu.Unlock()
	if tl == nil {
		tl = []collector.TimelineEvent{}
	}
	w.Header().Set("Content-Type", "application/json")
	b, _ := json.Marshal(struct {
		Days     int                       `json:"days"`
		Timeline []collector.TimelineEvent `json:"timeline"`
	}{days, tl})
	_, _ = w.Write(b)
}

// handleFileTimelineJSON 只返回当前文件时间线（供文件时间线 Tab 的「近N天」就地重建表格）。
func (s *Server) handleFileTimelineJSON(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	ft := s.last.FileTimeline
	days := s.scanDays
	s.mu.Unlock()
	if ft == nil {
		ft = []collector.FileTimelineItem{}
	}
	w.Header().Set("Content-Type", "application/json")
	b, _ := json.Marshal(struct {
		Days         int                          `json:"days"`
		FileTimeline []collector.FileTimelineItem `json:"fileTimeline"`
	}{days, ft})
	_, _ = w.Write(b)
}

// handleEventLogJSON 只返回当前日志审计事件（供日志审计 Tab 的「近N天」就地重建表格）。
func (s *Server) handleEventLogJSON(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	el := s.last.EventLogs
	days := s.scanDays
	s.mu.Unlock()
	if el == nil {
		el = []collector.EventLogItem{}
	}
	w.Header().Set("Content-Type", "application/json")
	b, _ := json.Marshal(struct {
		Days      int                      `json:"days"`
		EventLogs []collector.EventLogItem `json:"eventLogs"`
	}{days, el})
	_, _ = w.Write(b)
}

// handleWebLogJSON 只返回当前 Web 日志（供 Web 日志 Tab 的「近N天」就地重建表格）。
func (s *Server) handleWebLogJSON(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	wl := s.last.WebLogs
	days := s.scanDays
	s.mu.Unlock()
	if wl == nil {
		wl = []collector.WebLogItem{}
	}
	w.Header().Set("Content-Type", "application/json")
	b, _ := json.Marshal(struct {
		Days    int                    `json:"days"`
		WebLogs []collector.WebLogItem `json:"webLogs"`
	}{days, wl})
	_, _ = w.Write(b)
}

func (s *Server) handleIOC(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		s.SetIOCText(r.FormValue("ioc"))
		s.startScan()
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// handleAllow 导入白名单基线并重扫（命中项降级为正常，压制误报）。
func (s *Server) handleAllow(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		s.SetAllowText(r.FormValue("allow"))
		s.startScan()
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// handleRules 导入自定义规则并重扫（追加到内置规则集）。
func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		collector.SetExtraRulesText(r.FormValue("rules"))
		s.mu.Lock()
		s.hasLast = false
		s.mu.Unlock()
		s.startScan()
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// handleFeed 从远程情报源 URL 拉取最新 IOC/银狐特征，合并进当前 IOC 集合后重扫。
func (s *Server) handleFeed(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	data, err := feed.Fetch(r.FormValue("url"))
	v := url.Values{}
	if err != nil {
		v.Set("err", "拉取最新特征失败："+err.Error())
		http.Redirect(w, r, "/?"+v.Encode(), http.StatusSeeOther)
		return
	}
	parsed := ioc.Parse(string(data))
	s.mu.Lock()
	// copy-on-write：正在跑的后台扫描持有旧集合并在锁外 range 它的 map，
	// 就地 Merge 会与之并发读写同一批 map 而 fatal error。整体替换后旧集合只被读，安全。
	merged := s.iocSet.Clone()
	merged.Merge(parsed)
	s.iocSet = merged
	st := s.iocSet.Stats()
	s.mu.Unlock()
	s.startScan()
	v.Set("msg", fmt.Sprintf("已拉取最新特征，当前 IOC 合计 哈希 %d / IP %d / 域名 %d / 关键词 %d", st.Hashes, st.IPs, st.Domains, st.Keywords))
	http.Redirect(w, r, "/?"+v.Encode(), http.StatusSeeOther)
}

// actionHandler 把一个处置动作包装为 POST 处理器：执行 -> 写审计 -> 触发重扫 -> 带结果跳回首页。
//
// 审计在这里统一挂上，而不是逐个动作各写一遍：11 个动作共用这一层，漏写的可能性为零。
func (s *Server) actionHandler(label string, fn func(*http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		err := action.Do(label, auditTarget(r), "web "+clientIP(r), func() error { return fn(r) })
		s.startScan()
		v := url.Values{}
		if err != nil {
			v.Set("err", label+"失败："+err.Error())
		} else {
			v.Set("msg", label+" 已执行")
		}
		http.Redirect(w, r, "/?"+v.Encode(), http.StatusSeeOther)
	}
}

// auditTarget 把请求里的处置参数拼成一行，作为审计记录的作用对象。
//
// 从表单原样取而不是让每个动作自己上报，是为了让「新增动作自动被审计覆盖」这件事成立：
// 只要参数走 form，审计就记得到，不依赖开发者记得改审计代码。
//
// token 必须排除：它是访问凭据，写进 0600 的日志文件仍然是把长期有效的口令落盘，
// 而审计需要的只是「谁做了什么」，凭据本身不属于这个范畴。
func auditTarget(r *http.Request) string {
	_ = r.ParseForm()
	keys := make([]string, 0, len(r.Form))
	for k := range r.Form {
		if k == "token" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys) // 固定顺序，便于跨记录比对与 grep
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		v := strings.TrimSpace(r.Form.Get(k))
		if v == "" {
			continue
		}
		if len(v) > 512 { // 防止超长参数把单行日志撑爆
			v = v[:512] + "...(截断)"
		}
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, " ")
}

// clientIP 取请求来源地址（去掉端口）。
//
// 不信任 X-Forwarded-For：本工具默认只监听回环地址，这个头在这里只能由客户端伪造，
// 把它写进审计日志等于让被审计者自己填「我是谁」。
func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(r.URL.Query().Get("format"))
	switch format {
	case "ai", "ai-html", "ai-json":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "AI 报告仅接受 POST", http.StatusMethodNotAllowed)
			return
		}
	}
	res := s.ensureResult()
	switch format {
	case "json":
		data, err := report.JSON(res)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=guardian-report.json")
		_, _ = w.Write(data)
		return
	case "ioc":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=guardian-ioc.txt")
		_, _ = w.Write(report.IOCText(res))
		return
	case "recovery":
		data, err := report.RecoveryHTML(res)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=guardian-recovery-report.html")
		_, _ = w.Write(data)
		return
	case "recovery-plan":
		plan := recovery.BuildPlan(res, recoveryOptionsFromRequest(r))
		data, err := recovery.PlanJSON(plan)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=guardian-recovery-plan.json")
		_, _ = w.Write(data)
		return
	case "recovery-script":
		plan := recovery.BuildPlan(res, recoveryOptionsFromRequest(r))
		data, name, err := recovery.GenerateScript(plan)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if strings.HasSuffix(name, ".ps1") {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		} else {
			w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
		}
		w.Header().Set("Content-Disposition", "attachment; filename="+name)
		_, _ = w.Write(data)
		return
	case "ai", "ai-html":
		rep := s.aiReport(r, res)
		data, err := ai.HTML(rep)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=guardian-ai-report.html")
		_, _ = w.Write(data)
		return
	case "ai-json":
		rep := s.aiReport(r, res)
		data, err := ai.JSON(rep)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=guardian-ai-report.json")
		_, _ = w.Write(data)
		return
	}
	data, err := report.HTML(res)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=guardian-report.html")
	_, _ = w.Write(data)
}

func recoveryOptionsFromRequest(r *http.Request) recovery.Options {
	q := r.URL.Query()
	provider := q.Get("provider")
	if provider == "" {
		provider = "auto"
	}
	return recovery.Options{
		Provider:      provider,
		BackupSource:  q.Get("backupSource"),
		RestoreTarget: q.Get("restoreTarget"),
		GuardianPath:  "guardian",
	}
}

func (s *Server) aiReport(r *http.Request, res collector.ScanResult) ai.Report {
	q := r.URL.Query()
	cfg := ai.ConfigFromEnv()
	if v := q.Get("aiModel"); v != "" {
		cfg.Model = v
	}
	cfg.IncludeSensitive = q.Get("includeSensitive") == "1"
	plan := recovery.BuildPlan(res, recoveryOptionsFromRequest(r))
	rep, _ := ai.NewClient(cfg).Analyze(context.Background(), res, plan)
	return rep
}

func (s *Server) handleScanJSON(w http.ResponseWriter, r *http.Request) {
	data, err := report.JSON(s.ensureResult())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(data)
}

// ===== 模板数据 =====

type highlight struct {
	Kind   string
	Label  string
	Detail string
	Level  string
}

type pageData struct {
	AIReportHTML string
	AIReportJSON string

	Res       collector.ScanResult
	Generated string
	IOC       ioc.Stats
	Highs     []highlight
	Diff      collector.DiffReport
	Scanning  bool
	Aborting  bool // 已请求停止扫描、尚未收尾：按钮换成「正在停止…」，避免被当成没反应
	Msg       string
	Err       string
	Days      int // 当前采集回溯天数（0=默认7），用于时间线工具栏展示
	// Audit 本工具在这台机器上执行过的处置动作。放进首页而不是只落盘：使用者不会主动去
	// 翻 ~/.guardian 下的文件，而排查过程中「刚才是不是已经封过这个 IP 了」是高频问题。
	Audit     []action.AuditEntry
	AuditPath string
	// UnrunDims 本次未执行的采集维度数（平台不支持 + 被跳过）。在标签上挂个数字，
	// 是为了让人在读某个空标签页之前就先看到「有维度没跑」，而不是读完得出错误结论再回头发现。
	UnrunDims int
}

// auditDisplayLimit 首页展示的处置记录条数上限。完整记录始终在日志文件里，
// 这里只挡住「渲染上万条」这种极端情况。
const auditDisplayLimit = 300

func buildPage(res collector.ScanResult, stats ioc.Stats) pageData {
	p := pageData{Res: res, Generated: time.Now().Format("2006-01-02 15:04:05"), IOC: stats}
	p.AuditPath = action.AuditLogPath()
	// 读不出来就不展示：审计日志缺失不该让整个仪表盘打不开。
	p.Audit, _ = action.ReadAudit(auditDisplayLimit)
	for _, c := range res.Coverage {
		if !c.Ran() {
			p.UnrunDims++
		}
	}
	risk := func(l collector.RiskLevel) bool { return l == collector.RiskHigh || l == collector.RiskMedium }
	for _, x := range res.Processes {
		if risk(x.RiskLevel) {
			p.Highs = append(p.Highs, highlight{"进程", x.Name, firstNonEmpty(x.Exe, x.Cmdline), string(x.RiskLevel)})
		}
	}
	for _, x := range res.Connections {
		if risk(x.RiskLevel) {
			p.Highs = append(p.Highs, highlight{"网络", x.ProcessName, fmt.Sprintf("%s:%d", x.RemoteAddr, x.RemotePort), string(x.RiskLevel)})
		}
	}
	for _, x := range res.Persistence {
		if risk(x.RiskLevel) {
			p.Highs = append(p.Highs, highlight{"自启", x.Name, x.Command, string(x.RiskLevel)})
		}
	}
	for _, x := range res.Accounts {
		if risk(x.RiskLevel) {
			p.Highs = append(p.Highs, highlight{"账号", x.Username, firstReason(x.RiskReasons), string(x.RiskLevel)})
		}
	}
	for _, x := range res.EventLogs {
		if risk(x.RiskLevel) {
			// 并非所有日志项都来自 Windows 事件日志：USBSTOR 注册表、auditd、wtmp
			// 这些来源没有事件 ID，直接拼会渲染成「0 USB存储接入」。
			// 表格模板里已有 {{if .EventID}} 的处理，这里对齐同样的判断。
			label := x.Category
			if x.EventID != 0 {
				label = strconv.Itoa(x.EventID) + " " + label
			}
			p.Highs = append(p.Highs, highlight{"日志", label, firstReason(x.RiskReasons), string(x.RiskLevel)})
		}
	}
	for _, x := range res.FileTimeline {
		if risk(x.RiskLevel) {
			p.Highs = append(p.Highs, highlight{"文件", x.Name, x.Path, string(x.RiskLevel)})
		}
	}
	for _, x := range res.WebLogs {
		if risk(x.RiskLevel) {
			p.Highs = append(p.Highs, highlight{"Web日志", x.ClientIP, firstReason(x.RiskReasons), string(x.RiskLevel)})
		}
	}
	for _, x := range res.CmdHistory {
		if risk(x.RiskLevel) {
			p.Highs = append(p.Highs, highlight{"命令历史", x.User, x.Command, string(x.RiskLevel)})
		}
	}
	for _, x := range res.Integrity {
		if risk(x.RiskLevel) {
			p.Highs = append(p.Highs, highlight{"完整性", x.Path, firstReason(x.RiskReasons), string(x.RiskLevel)})
		}
	}
	return p
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func firstReason(rs []string) string {
	if len(rs) > 0 {
		return rs[0]
	}
	return ""
}

var dashboardTmpl = template.Must(template.New("dash").Funcs(template.FuncMap{
	"join":  func(s []string) string { return strings.Join(s, "；") },
	"label": riskLabel,
	"hsize": humanSize,
	"ts":    unixMilliTime,
	"uts":   unixSecTime,
	"isJVM": collector.IsJVMProc,
}).Parse(dashboardHTML))

func riskLabel(l collector.RiskLevel) string {
	switch l {
	case collector.RiskHigh:
		return "高危"
	case collector.RiskMedium:
		return "可疑"
	case collector.RiskLow:
		return "关注"
	default:
		return "正常"
	}
}

// humanSize 把字节数格式化为人类可读单位（B/KB/MB/GB…）。
func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + " B"
	}
	div, exp := int64(unit), 0
	for x := n / unit; x >= unit; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

func unixMilliTime(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).Format("2006-01-02 15:04:05")
}

// unixSecTime 把秒级时间戳格式化成与各表格一致的本地时间。
//
// 审计日志里存的是 RFC3339（带时区，便于跨机归档和与系统日志对齐），但界面上换成
// 「2006-01-02 15:04:05」：一是与其他维度的时间列对齐，二是表格的时间范围过滤器按这个格式解析。
func unixSecTime(sec int64) string {
	if sec <= 0 {
		return ""
	}
	return time.Unix(sec, 0).Format("2006-01-02 15:04:05")
}

const scanningHTML = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8">
<meta http-equiv="refresh" content="2"><title>Guardian · 扫描中</title>
<style>body{background:#0f121c;color:#e6e9f0;font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;display:flex;height:100vh;margin:0;align-items:center;justify-content:center;flex-direction:column;gap:16px}
.s{width:42px;height:42px;border:4px solid #2a3147;border-top-color:#38bdf8;border-radius:50%;animation:spin 1s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.ab{background:#1d2435;color:#e6e9f0;border:1px solid #2a3147;border-radius:8px;padding:7px 16px;font-size:13px;cursor:pointer;font-family:inherit}
.ab:hover{border-color:#f87171;color:#fca5a5}
.h{color:#94a3b8;font-size:12px;max-width:540px;text-align:center;line-height:1.8;padding:0 16px}</style></head>
<body><div class="s"></div><div>{{STEP}}（首次扫描需数秒，页面每 2 秒自动刷新）</div>{{ABORT}}</body></html>`

// 「停止」在扫描中页上比在首页更要紧：这里连一份旧结果都没有，页面除了转圈什么
// 都不显示。撞上断连的网络挂载点或超大磁盘时它可以转上几十分钟，而在此之前唯一的
// 出路是去杀进程——那样连已经跑完的十几个维度一起丢掉。
const abortFormHTML = `<form method="post" action="/scan/abort" style="margin:0"><button class="ab" type="submit">■ 停止扫描</button></form>
<div class="h">停止后不再开始新的采集，已采到的部分照常汇总成一份结果，并在覆盖清单里标注哪些维度没查完</div>`

// 措辞要顶住「按了没反应」这个判断：正在跑的片段停不下来（Go 不能强杀 goroutine），
// 用户看到的就是按完之后圈还在转。不预先讲清这一点，他会认定按钮坏了然后去杀进程。
const abortingHTML = `<div class="h">■ 已请求停止：不再开始新的采集片段，正在运行的那一项会跑到自然结束，随后汇总已采集到的部分。<br>这可能还需要十几秒，请不要关掉进程——现在杀进程会把已经采到的结果一起丢掉。</div>`

const authHTML = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Guardian · 访问验证</title>
<style>body{background:#0f121c;color:#e6e9f0;font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;display:flex;height:100vh;margin:0;align-items:center;justify-content:center}
.box{width:min(420px,calc(100vw - 32px));background:#161b29;border:1px solid #2a3147;border-radius:10px;padding:24px;box-shadow:0 18px 60px rgba(0,0,0,.28)}
h1{font-size:20px;margin:0 0 8px}p{color:#94a3b8;line-height:1.6;margin:0 0 18px}input{width:100%;background:#0f121c;color:#e6e9f0;border:1px solid #2a3147;border-radius:8px;padding:10px 12px;font-size:14px}button{margin-top:12px;width:100%;background:#38bdf8;color:#06121c;border:0;border-radius:8px;padding:10px 12px;font-weight:700;cursor:pointer}</style></head>
<body><form class="box" method="get" action="/"><h1>需要访问 Token</h1><p>这个 Guardian Web 端已开启外部访问保护。请输入启动时终端输出的 token。</p><input name="token" type="password" autocomplete="off" autofocus><button type="submit">进入</button></form></body></html>`

// scanningPage 渲染「扫描中」页面，并注入当前扫描步骤（来自 collector 进度）。
// aborting 为真时把「停止」按钮换成中断进行中的说明，而不是留一个再点也无用的按钮。
func scanningPage(aborting bool) string {
	step := collector.CurrentProgress()
	if step == "" {
		step = "正在采集主机信息…"
	}
	block := abortFormHTML
	if aborting {
		block = abortingHTML
	}
	out := strings.Replace(scanningHTML, "{{STEP}}", template.HTMLEscapeString(step), 1)
	return strings.Replace(out, "{{ABORT}}", block, 1)
}

const dashboardHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Guardian · 应急响应 Web 端 · {{.Res.Host.Hostname}}</title>
<style>
  :root{--bg:#0f121c;--elev:#161b29;--elev2:#1d2435;--border:#2a3147;--text:#e6e9f0;--dim:#94a3b8;
    --high:#f87171;--medium:#fbbf24;--low:#60a5fa;--ok:#34d399;--accent:#38bdf8;}
  *{box-sizing:border-box;}
  body{margin:0;background:var(--bg);color:var(--text);font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;font-size:13px;}
  header{display:flex;align-items:center;gap:18px;padding:12px 22px;background:var(--elev);border-bottom:1px solid var(--border);flex-wrap:wrap;}
  .brand{font-size:18px;font-weight:700;letter-spacing:.5px;}
  .brand small{display:block;font-size:11px;color:var(--dim);font-weight:400;}
  .host{font-size:12px;color:var(--dim);line-height:1.5;}
  .host b{color:var(--text);}
  .actions{margin-left:auto;display:flex;gap:10px;align-items:center;flex-wrap:wrap;}
  .btn{background:var(--elev2);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:7px 14px;font-size:13px;cursor:pointer;text-decoration:none;display:inline-block;}
  .btn:hover{border-color:var(--accent);}
  .btn.primary{background:var(--accent);color:#06121c;border-color:var(--accent);font-weight:600;}
  main{padding:18px 22px;}
  .banner{padding:9px 14px;border-radius:8px;margin-bottom:14px;font-size:13px;}
  .banner.ok{background:rgba(52,211,153,.14);border:1px solid rgba(52,211,153,.45);color:var(--ok);}
  .banner.err{background:rgba(239,68,68,.14);border:1px solid rgba(239,68,68,.45);color:var(--high);}
  .banner.scan{background:rgba(245,158,11,.12);border:1px solid rgba(245,158,11,.4);color:var(--medium);}
  .abortbtn{margin-left:12px;padding:3px 12px;font-size:12px;border-color:rgba(248,113,113,.5);color:#fca5a5;vertical-align:baseline;}
  .abortbtn:hover{border-color:var(--high);background:rgba(248,113,113,.12);}
  /* 禁用态必须看得出来：按下之后中断要十几秒才收尾，按钮若仍是可点的样子，
     用户会反复点，最后判定它坏了而去杀进程——那正是中断要避免的结局。 */
  .abortbtn[disabled]{opacity:.55;cursor:default;border-color:var(--border);color:var(--dim);background:var(--elev2);}
  /* env/info 单独立类而不是复用 .scan：页面底部的轮询脚本靠 querySelector('.banner.scan')
     判断「是否正在扫描」，蹭那个类会让一条常驻的环境声明把页面变成永久自动刷新。 */
  .banner.env{background:rgba(245,158,11,.14);border:1px solid rgba(245,158,11,.5);color:var(--medium);line-height:1.8;}
  /* timeout 比 env 更红：视野受限时数字至少是那个视野里的真话，采集卡住时数字
     连真话都不是。同样不能蹭 .banner.scan，那个类会被轮询脚本当成扫描进行中。 */
  .banner.timeout{background:rgba(239,68,68,.14);border:1px solid rgba(239,68,68,.55);color:#fca5a5;line-height:1.8;}
  .banner.info{background:rgba(59,130,246,.12);border:1px solid rgba(59,130,246,.45);color:#93c5fd;line-height:1.8;}
  .banner ul{margin:6px 0 0;padding-left:20px;}
  .banner li{margin:2px 0;}
  .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:12px;margin-bottom:16px;}
  .card{background:var(--elev);border:1px solid var(--border);border-radius:10px;padding:14px;}
  .num{font-size:26px;font-weight:700;}
  .lbl{color:var(--dim);font-size:12px;margin-top:2px;}
  .c-high .num{color:var(--high);}.c-medium .num{color:var(--medium);}.c-low .num{color:var(--low);}
  nav.tabs{display:flex;gap:4px;border-bottom:1px solid var(--border);margin-bottom:14px;flex-wrap:wrap;}
  .tab{background:none;border:none;color:var(--dim);padding:9px 16px;font-size:14px;cursor:pointer;border-bottom:2px solid transparent;}
  .tab:hover{color:var(--text);}
  .tab.active{color:var(--accent);border-bottom-color:var(--accent);font-weight:600;}
  section.pane{display:none;}
  section.pane.active{display:block;}
  .filter{width:320px;max-width:60%;background:var(--elev2);border:1px solid var(--border);border-radius:8px;color:var(--text);padding:7px 10px;margin-bottom:10px;font-size:13px;}
  .tlbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px;}
  .tlbar label{color:var(--dim);font-size:12px;display:flex;align-items:center;gap:4px;}
  .tlbar input[type=datetime-local],.tlbar input[type=number]{background:var(--elev2);border:1px solid var(--border);border-radius:8px;color:var(--text);padding:6px 8px;font-size:12px;color-scheme:dark;}
  .tlbtn{background:var(--elev2);border:1px solid var(--border);border-radius:8px;color:var(--text);padding:6px 12px;font-size:12px;cursor:pointer;}
  .tlbtn:hover{border-color:#38bdf8;}
  .tlcount{color:var(--dim);font-size:12px;margin-left:auto;}
  .tlcur{color:var(--text);font-size:12px;background:var(--elev2);border:1px solid var(--border);border-radius:8px;padding:5px 10px;}
  .tlcur b{color:#38bdf8;}
  .tlsep{color:var(--border);}
  .tlstatus{color:#38bdf8;font-size:12px;}
  .tlbtn:disabled{opacity:.5;cursor:not-allowed;}
  .tlhint{color:var(--dim);font-size:11px;margin:-4px 0 10px;}
  table{width:100%;border-collapse:collapse;background:var(--elev);border:1px solid var(--border);border-radius:8px;overflow:hidden;}
  th,td{padding:7px 10px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top;word-break:break-all;}
  th{background:var(--elev2);color:var(--dim);font-weight:600;white-space:nowrap;position:sticky;top:0;}
  tr:hover td{background:rgba(56,189,248,.05);}
  .mono{font-family:"Cascadia Code","Consolas",monospace;font-size:12px;}
  .badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;font-weight:600;white-space:nowrap;}
  .b-high{background:rgba(239,68,68,.18);color:var(--high);border:1px solid rgba(239,68,68,.45);}
  .b-medium{background:rgba(245,158,11,.16);color:var(--medium);border:1px solid rgba(245,158,11,.45);}
  .b-low{background:rgba(59,130,246,.16);color:var(--low);border:1px solid rgba(59,130,246,.4);}
  .b-info{background:rgba(148,163,184,.12);color:var(--dim);border:1px solid rgba(148,163,184,.3);}
  .reasons{color:var(--medium);font-size:12px;}
  .empty{color:var(--ok);padding:10px 0;}
  .act{background:var(--elev2);border:1px solid var(--border);border-radius:6px;color:var(--text);padding:3px 9px;font-size:12px;cursor:pointer;}
  .act:hover{border-color:var(--accent);}
  .act.danger{color:var(--high);border-color:rgba(239,68,68,.45);}
  form.inline{display:inline;margin-right:4px;}
  details.ioc{margin-bottom:14px;background:var(--elev);border:1px solid var(--border);border-radius:10px;padding:10px 14px;}
  details.ioc summary{cursor:pointer;color:var(--accent);}
  textarea{width:100%;height:120px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:8px;font-family:"Cascadia Code","Consolas",monospace;font-size:12px;margin:8px 0;}
  footer{color:var(--dim);font-size:11px;border-top:1px solid var(--border);padding:12px 22px;}
  h2{font-size:15px;margin:18px 0 8px;border-left:3px solid var(--accent);padding-left:9px;}
</style>
</head>
<body>
<header>
  <div class="brand">🛡 Guardian<small>纯 Go Web 端 · 应急响应</small></div>
  <div class="host">
    主机 <b>{{.Res.Host.Hostname}}</b> · {{.Res.Host.Platform}} {{.Res.Host.PlatformVer}}（{{.Res.Host.KernelArch}}）<br>
    扫描 {{.Res.ScanTime}} · 耗时 {{.Res.DurationMs}}ms · 页面 {{.Generated}}{{if .Res.ToolVersion}} · Guardian {{.Res.ToolVersion}}{{end}}
  </div>
  <div class="actions">
    <form method="post" action="/scan" style="margin:0"><button class="btn primary" type="submit">↻ 重新扫描</button></form>
    <a class="btn" href="/report?format=html">导出 HTML</a>
    <a class="btn" href="/report?format=json">导出 JSON</a>
    <a class="btn" href="/report?format=ioc">导出 IOC</a>
    <a class="btn primary" href="/report?format=recovery">AI恢复报告</a>
    <a class="btn" href="/report?format=recovery-plan">恢复计划JSON</a>
    <a class="btn" href="/report?format=recovery-script">恢复脚本</a>
    <form method="post" action="{{.AIReportHTML}}" style="margin:0">
      <button class="btn primary" type="submit">AI专家报告</button>
      <button class="btn" type="submit" formaction="{{.AIReportJSON}}">AI报告JSON</button>
    </form>
    <form method="post" action="/action/isolate" style="margin:0" onsubmit="return confirm('⚠ 确认【网络隔离】本机？\n将用防火墙阻断所有进出站流量（切断 C2 回连 / 横向 / 数据外传），但同时会断开本机的远程连接(含 RDP / 远程访问本页面)！\n请确保你有本地或控制台通道，再继续。')"><button class="btn danger" type="submit">⛔ 网络隔离</button></form>
    <form method="post" action="/action/unisolate" style="margin:0" onsubmit="return confirm('确认【解除隔离】、还原到隔离前的防火墙策略？')"><button class="btn" type="submit">✓ 解除隔离</button></form>
    <form method="post" action="/action/unban" style="margin:0;display:flex;gap:4px" onsubmit="return confirm('确认解除对该 IP 的防火墙封禁？')"><input name="ip" required placeholder="要解封的 IP" style="width:118px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:0 8px;font-size:12px"><button class="btn" type="submit">解封 IP</button></form>
  </div>
</header>
<main>
  {{if .Msg}}<div class="banner ok">✓ {{.Msg}}</div>{{end}}
  {{if .Err}}<div class="banner err">✗ {{.Err}}</div>{{end}}
  {{if .Scanning}}<div class="banner scan"><span id="scanmsg">{{if .Aborting}}■ 已请求停止，正在汇总已采集到的部分…（正在跑的那一项要跑完，可能还需十几秒）{{else}}⟳ 正在后台重新扫描…页面将自动刷新{{end}}</span>{{if not .Aborting}}<button class="btn abortbtn" id="abortbtn" type="button" onclick="abortScan(this)">■ 停止扫描</button>{{end}}</div>{{end}}
  {{if .Res.Summary.SilverFoxCount}}<div class="banner err">🦊 检测到<b>疑似银狐木马(ValleyRAT/Winos)</b> {{.Res.Summary.SilverFoxCount}} 处！请在各 Tab 查看标红项并处置（结束进程 / 隔离文件 / 删服务·任务 / 封禁 C2）。</div>{{end}}
  {{if .Res.Summary.FamilyCount}}<div class="banner err">🧬 检测到<b>已知恶意家族特征</b> {{.Res.Summary.FamilyCount}} 处（CobaltStrike / Mimikatz / PlugX / 远控 / 挖矿 / 勒索等）！请在各 Tab 查看标红项并处置。</div>{{end}}

  {{/* 运行环境声明排在统计卡片之前。视野受限时下面每一个数字都只描述那个受限
       视野——「进程 47」在容器里是真话，读的人却会把它当成宿主机的进程总数。
       声明放到数字后面就晚了。 */}}
  {{if .Res.Runtime.Kind}}{{with .Res.Runtime}}
  {{if .Isolated}}<div class="banner env">⚠ 本次扫描运行在<b>{{.Headline}}</b>——下面所有结论的适用范围受此限制：
    <ul>{{range .Scope}}<li>{{.}}</li>{{end}}</ul>
    {{if .Evidence}}<div style="margin-top:6px;opacity:.8;font-size:12px">判定依据：{{range .Evidence}}{{.}}；{{end}}</div>{{end}}
  </div>
  {{else}}<div class="tlhint" style="margin-bottom:14px">运行环境 <b>{{.Headline}}</b>{{range .Scope}}<br>{{.}}{{end}}</div>{{end}}
  {{if .Blindspots}}<div class="banner info">本机存在本次采集进不去的环境：
    <ul>{{range .Blindspots}}<li>{{.}}</li>{{end}}</ul>
  </div>{{end}}
  {{end}}{{else}}<div class="tlhint" style="margin-bottom:14px">本次结果未附运行环境声明（可能来自旧版本导入）——无法确认采集是否受容器或 WSL 等隔离环境遮挡</div>{{end}}

  {{/* 超时声明同样排在卡片之前：卡住的采集会让下面的数字变小甚至归零，
       而小和零看上去就是「干净」。 */}}
  {{if .Res.TimeoutHeadline}}<div class="banner timeout">⚠ {{.Res.TimeoutHeadline}}——下面的数字是不完整的：
    <ul>{{range .Res.TimeoutScope}}<li>{{.}}</li>{{end}}</ul>
  </div>{{end}}

  <div class="cards">
    <div class="card c-high" onclick="goTab('overview')" style="cursor:pointer"><div class="num">{{.Res.Summary.HighCount}}</div><div class="lbl">高危项</div></div>
    <div class="card c-medium" onclick="goTab('overview')" style="cursor:pointer"><div class="num">{{.Res.Summary.MediumCount}}</div><div class="lbl">可疑项</div></div>
    <div class="card c-low" onclick="goTab('overview')" style="cursor:pointer"><div class="num">{{.Res.Summary.LowCount}}</div><div class="lbl">关注项</div></div>
    <div class="card" onclick="goTab('process')" style="cursor:pointer"><div class="num">{{.Res.Summary.ProcessCount}}</div><div class="lbl">进程</div></div>
    <div class="card" onclick="goTab('network')" style="cursor:pointer"><div class="num">{{.Res.Summary.ConnectionCount}}</div><div class="lbl">连接</div></div>
    <div class="card" onclick="goTab('persistence')" style="cursor:pointer"><div class="num">{{.Res.Summary.PersistenceCount}}</div><div class="lbl">自启项</div></div>
    <div class="card" onclick="goTab('accounts')" style="cursor:pointer"><div class="num">{{.Res.Summary.AccountCount}}</div><div class="lbl">账号</div></div>
    <div class="card" onclick="goTab('eventlog')" style="cursor:pointer"><div class="num">{{.Res.Summary.EventLogCount}}</div><div class="lbl">日志事件</div></div>
    <div class="card" onclick="goTab('filetimeline')" style="cursor:pointer"><div class="num">{{.Res.Summary.FileTimelineCount}}</div><div class="lbl">文件时间线</div></div>
    <div class="card" onclick="goTab('weblog')" style="cursor:pointer"><div class="num">{{.Res.Summary.WebLogCount}}</div><div class="lbl">Web 日志</div></div>
    <div class="card" onclick="goTab('cmdhist')" style="cursor:pointer"><div class="num">{{.Res.Summary.CmdHistoryCount}}</div><div class="lbl">命令历史</div></div>
    <div class="card" onclick="goTab('integrity')" style="cursor:pointer"><div class="num">{{.Res.Summary.IntegrityCount}}</div><div class="lbl">命令完整性</div></div>
    <div class="card" onclick="goTab('rules')" style="cursor:pointer"><div class="num">{{.Res.Summary.RuleHitCount}}</div><div class="lbl">规则命中</div></div>
    <div class="card" onclick="goTab('memshell')" style="cursor:pointer"><div class="num">{{.Res.Summary.MemShellCount}}</div><div class="lbl">内存马</div></div>
    <div class="card" onclick="goTab('execart')" style="cursor:pointer"><div class="num">{{.Res.Summary.ExecArtifactCount}}</div><div class="lbl">执行痕迹</div></div>
    <div class="card" onclick="goTab('netrecon')" style="cursor:pointer"><div class="num">{{.Res.Summary.NetReconCount}}</div><div class="lbl">网络快照</div></div>
    {{if .Diff.HasPrev}}<div class="card c-medium"><div class="num">{{.Diff.Count}}</div><div class="lbl">较上次新增</div></div>{{end}}
  </div>

  <nav class="tabs">
    <button class="tab active" data-tab="overview">概览</button>
    <button class="tab" data-tab="process">进程</button>
    <button class="tab" data-tab="network">网络</button>
    <button class="tab" data-tab="persistence">自启 / 持久化</button>
    <button class="tab" data-tab="sshchg">SSH 改动</button>
    <button class="tab" data-tab="accounts">账号</button>
    <button class="tab" data-tab="eventlog">日志审计</button>
    <button class="tab" data-tab="filetimeline">文件时间线</button>
    <button class="tab" data-tab="weblog">Web 日志</button>
    <button class="tab" data-tab="timeline">攻击时间线</button>
    <button class="tab" data-tab="cmdhist">命令历史</button>
    <button class="tab" data-tab="integrity">命令完整性</button>
    <button class="tab" data-tab="rules">规则命中</button>
    <button class="tab" data-tab="memshell">内存马</button>
    <button class="tab" data-tab="execart">执行痕迹</button>
    <button class="tab" data-tab="netrecon">网络快照</button>
    <button class="tab" data-tab="coverage">采集范围{{if .UnrunDims}} <span class="badge b-medium">{{.UnrunDims}}</span>{{end}}</button>
    <button class="tab" data-tab="audit">处置记录{{if .Audit}} <span class="badge b-info">{{len .Audit}}</span>{{end}}</button>
    {{if .Diff.HasPrev}}<button class="tab" data-tab="diff">变化对比</button>{{end}}
  </nav>

  <section class="pane active" id="overview">
    <details class="ioc" {{if .IOC.Total}}open{{end}}>
      <summary>威胁情报 (IOC) 导入 ── 当前已加载：哈希 {{.IOC.Hashes}} · IP {{.IOC.IPs}} · 域名 {{.IOC.Domains}} · 关键词 {{.IOC.Keywords}}</summary>
      <form method="post" action="/ioc">
        <textarea name="ioc" placeholder="44d88612fea8a8f36de82e1278abb02f&#10;8.8.8.8&#10;evil.example.com&#10;xmrig&#10;# 每行/逗号/空格分隔，# 之后为注释，命中即升为高危"></textarea>
        <button class="btn primary" type="submit">导入并重新比对</button>
      </form>
      <form method="post" action="/feed" style="margin-top:8px;display:flex;gap:8px;align-items:center">
        <input name="url" placeholder="情报源 URL（返回纯文本 IOC：哈希/IP/域名/关键词，每行一个）— 拉取银狐最新特征" style="flex:1;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:8px 10px;font-size:12px">
        <button class="btn" type="submit">⬇ 拉取最新特征</button>
      </form>
      <form method="post" action="/allow" style="margin-top:8px">
        <textarea name="allow" placeholder="白名单基线（路径/哈希/IP/域名/关键词，每行一个）— 命中即降级为正常，压制已知良性的误报"></textarea>
        <button class="btn" type="submit">✓ 导入白名单并重扫</button>
      </form>
      <form method="post" action="/rules" style="margin-top:8px">
        <textarea name="rules" placeholder="自定义规则：[规则名|家族|阈值] 后接 str:明文 / hex:4D5A / re:正则 — 追加到内置规则，扫描落地脚本·可执行文件"></textarea>
        <button class="btn" type="submit">✓ 导入规则并重扫</button>
      </form>
    </details>
    <h2>重点关注（高危 / 可疑）</h2>
    {{if .Highs}}
    <table><thead><tr><th>风险</th><th>类别</th><th>对象</th><th>详情</th></tr></thead><tbody>
    {{range .Highs}}<tr>
      <td><span class="badge b-{{.Level}}">{{if eq .Level "high"}}高危{{else}}可疑{{end}}</span></td>
      <td>{{.Kind}}</td><td>{{.Label}}</td><td class="mono">{{.Detail}}</td>
    </tr>{{end}}
    </tbody></table>
    {{else}}<div class="empty">✓ 未发现高危 / 可疑项（仍建议逐 Tab 复核）</div>{{end}}
  </section>

  <section class="pane" id="process">
    <div class="tlbar">
      <input class="filter" id="tp_q" placeholder="过滤进程…" onkeyup="tfApply('tp',5)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="tp_from" step="1" onchange="tfApply('tp',5)"></label>
      <label>止 <input type="datetime-local" id="tp_to" step="1" onchange="tfApply('tp',5)"></label>
      <button class="tlbtn" onclick="tfClear('tp',5)">清除</button>
      <button class="tlbtn" onclick="tfSort('tp')">⇅ 时间正序/倒序</button>
      <span id="tp_cnt" class="tlcount"></span>
    </div>
    <table id="tp"><thead><tr><th>风险</th><th>PID</th><th>进程</th><th>用户</th><th>CPU%</th><th>启动时间</th><th>路径 / 命令行</th><th>处置</th></tr></thead><tbody>
    {{range .Res.Processes}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td>{{.PID}}</td>
      <td>{{.Name}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td>{{.Username}}</td>
      <td>{{printf "%.1f" .CPUPercent}}</td>
      <td class="mono">{{ts .CreateTime}}</td>
      <td class="mono">{{.Exe}}{{if .Cmdline}}<br>{{.Cmdline}}{{end}}</td>
      <td>
        <form class="inline" method="post" action="/action/kill" onsubmit="return confirm('确认结束进程 {{.Name}}（PID {{.PID}}）？')"><input type="hidden" name="pid" value="{{.PID}}"><button class="act danger" type="submit">结束</button></form>
        {{if .Exe}}<form class="inline" method="post" action="/action/quarantine" onsubmit="return confirm('确认隔离文件 {{.Exe}} ？')"><input type="hidden" name="path" value="{{.Exe}}"><button class="act" type="submit">隔离</button></form>{{end}}
      </td>
    </tr>{{end}}
    </tbody></table>
  </section>

  <section class="pane" id="network">
    <div class="tlbar">
      <input class="filter" id="tn_q" placeholder="过滤连接…" onkeyup="tfApply('tn',5)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="tn_from" step="1" onchange="tfApply('tn',5)"></label>
      <label>止 <input type="datetime-local" id="tn_to" step="1" onchange="tfApply('tn',5)"></label>
      <button class="tlbtn" onclick="tfClear('tn',5)">清除</button>
      <button class="tlbtn" onclick="tfSort('tn')">⇅ 时间正序/倒序</button>
      <span id="tn_cnt" class="tlcount"></span>
    </div>
    <table id="tn"><thead><tr><th>风险</th><th>协议</th><th>本地</th><th>远端</th><th>状态</th><th>采集时间</th><th>PID</th><th>进程</th><th>处置</th></tr></thead><tbody>
    {{range .Res.Connections}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td>{{.Proto}}</td>
      <td class="mono">{{.LocalAddr}}:{{.LocalPort}}</td>
      <td class="mono">{{if .RemoteAddr}}{{.RemoteAddr}}:{{.RemotePort}}{{else}}-{{end}}</td>
      <td>{{.Status}}</td><td class="mono">{{$.Res.ScanTime}}</td><td>{{.PID}}</td>
      <td>{{.ProcessName}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td>{{if .RemoteAddr}}<form class="inline" method="post" action="/action/ban" onsubmit="return confirm('确认用防火墙封禁 {{.RemoteAddr}} ？')"><input type="hidden" name="ip" value="{{.RemoteAddr}}"><button class="act danger" type="submit">封禁IP</button></form>{{end}}</td>
    </tr>{{end}}
    </tbody></table>
  </section>

  <section class="pane" id="persistence">
    <div class="tlbar">
      <input class="filter" id="ts_q" placeholder="过滤自启项…" onkeyup="tfApply('ts',4)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="ts_from" step="1" onchange="tfApply('ts',4)"></label>
      <label>止 <input type="datetime-local" id="ts_to" step="1" onchange="tfApply('ts',4)"></label>
      <button class="tlbtn" onclick="tfClear('ts',4)">清除</button>
      <button class="tlbtn" onclick="tfSort('ts')">⇅ 时间正序/倒序</button>
      <span id="ts_cnt" class="tlcount"></span>
    </div>
    <table id="ts"><thead><tr><th>风险</th><th>类型</th><th>名称</th><th>用户</th><th>采集时间</th><th>命令 / 路径</th><th>处置</th></tr></thead><tbody>
    {{range .Res.Persistence}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td>{{.Category}}</td>
      <td>{{.Name}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td>{{.User}}</td>
      <td class="mono">{{$.Res.ScanTime}}</td>
      <td class="mono">{{.Command}}<br>{{.Location}}</td>
      <td>
        {{if eq .Category "计划任务"}}<form class="inline" method="post" action="/action/del-task" onsubmit="return confirm('确认删除计划任务 {{.Name}} ？')"><input type="hidden" name="name" value="{{.Name}}"><button class="act danger" type="submit">删除任务</button></form>
        {{else if eq .Category "自启服务"}}<form class="inline" method="post" action="/action/del-service" onsubmit="return confirm('确认删除服务 {{.Name}} ？')"><input type="hidden" name="name" value="{{.Name}}"><button class="act danger" type="submit">删除服务</button></form>
        {{else if or (eq .Category "SUID/SGID") (eq .Category "启动文件夹") (eq .Category "Webshell")}}<form class="inline" method="post" action="/action/quarantine" onsubmit="return confirm('确认隔离文件 {{.Command}} ？')"><input type="hidden" name="path" value="{{.Command}}"><button class="act" type="submit">隔离文件</button></form>
        {{else}}—{{end}}
      </td>
    </tr>{{end}}
    </tbody></table>
  </section>

  <section class="pane" id="sshchg">
    <p class="muted" style="margin:8px 0">SSH 关键文件改动时间与配置审计（红队改 sshd / 公钥做后门的直接证据；mtime 可被 touch 伪造，ctime 更可信）。这些项同时计入「自启/持久化」，此处单独聚合便于快速定位。</p>
    <div class="tlbar">
      <input class="filter" id="tssh_q" placeholder="过滤 SSH 项…" onkeyup="tfApply('tssh',3)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="tssh_from" step="1" onchange="tfApply('tssh',3)"></label>
      <label>止 <input type="datetime-local" id="tssh_to" step="1" onchange="tfApply('tssh',3)"></label>
      <button class="tlbtn" onclick="tfClear('tssh',3)">清除</button>
      <button class="tlbtn" onclick="tfSort('tssh')">⇅ 时间正序/倒序</button>
      <span id="tssh_cnt" class="tlcount"></span>
    </div>
    <table id="tssh"><thead><tr><th>风险</th><th>类型</th><th>对象</th><th>改动时间 / 详情</th><th>路径</th></tr></thead><tbody>
    {{range .Res.Persistence}}{{if or (eq .Category "SSH配置时间") (eq .Category "SSH授权时间") (eq .Category "SSHD程序") (eq .Category "SSH配置审计") (eq .Category "SSH授权审计") (eq .Category "SSH库劫持") (eq .Category "SSH客户端后门") (eq .Category "SSH私钥") (eq .Category "SSH出站") (eq .Category "SSH登录脚本")}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td>{{.Category}}</td>
      <td>{{.Name}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td class="mono">{{.Command}}</td>
      <td class="mono">{{.Location}}</td>
    </tr>{{end}}{{end}}
    </tbody></table>
  </section>

  <section class="pane" id="accounts">
    <div class="tlbar">
      <input class="filter" id="ta_q" placeholder="过滤账号…" onkeyup="tfApply('ta',6)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="ta_from" step="1" onchange="tfApply('ta',6)"></label>
      <label>止 <input type="datetime-local" id="ta_to" step="1" onchange="tfApply('ta',6)"></label>
      <button class="tlbtn" onclick="tfClear('ta',6)">清除</button>
      <button class="tlbtn" onclick="tfSort('ta')">⇅ 时间正序/倒序</button>
      <span id="ta_cnt" class="tlcount"></span>
    </div>
    <table id="ta"><thead><tr><th>风险</th><th>账号</th><th>UID</th><th>口令</th><th>sudo</th><th>SSH公钥</th><th>最近变更</th><th>Shell</th><th>用户组</th><th>处置</th></tr></thead><tbody>
    {{range .Res.Accounts}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td>{{.Username}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td>{{.UID}}</td><td>{{.PasswdStatus}}</td>
      <td class="mono">{{.Sudo}}</td>
      <td class="mono">{{if .SSHKeys}}{{.SSHKeys}} 条 {{.SSHKeyInfo}}{{end}}</td>
      <td class="mono">{{.LastChange}}</td>
      <td class="mono">{{.Shell}}</td><td>{{.Groups}}</td>
      <td>
        {{if or (eq .PasswdStatus "已禁用") (eq .PasswdStatus "已锁定")}}
        <form class="inline" method="post" action="/action/enable" onsubmit="return confirm('确认启用账号 {{.Username}} ？')"><input type="hidden" name="user" value="{{.Username}}"><button class="act" type="submit">启用</button></form>
        {{else}}
        <form class="inline" method="post" action="/action/disable" onsubmit="return confirm('确认禁用账号 {{.Username}} ？')"><input type="hidden" name="user" value="{{.Username}}"><button class="act" type="submit">禁用</button></form>
        {{end}}
        <form class="inline" method="post" action="/action/del-account" onsubmit="return confirm('确认删除账号 {{.Username}} ？此操作不可逆！')"><input type="hidden" name="user" value="{{.Username}}"><button class="act danger" type="submit">删除</button></form>
      </td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.Accounts}}<div class="empty">无账号数据（账号排查目前支持 Linux 目标）</div>{{end}}
  </section>

  <section class="pane" id="eventlog">
    <div class="tlbar">
      <span class="tlcur">采集回溯 <b id="e_cur">{{if .Days}}{{.Days}}{{else}}7{{end}}</b> 天</span>
      <button class="tlbtn collectbtn" onclick="ecScan(1)">近1天</button>
      <button class="tlbtn collectbtn" onclick="ecScan(7)">近7天</button>
      <button class="tlbtn collectbtn" onclick="ecScan(30)">近30天</button>
      <label>近 <input type="number" id="e_days" min="1" placeholder="N" style="width:58px" onkeydown="if(event.key==='Enter'){ecScan(parseInt(this.value,10));return false;}"> 天 <button class="tlbtn collectbtn" onclick="ecScan(parseInt(document.getElementById('e_days').value,10))">采集并查看</button></label>
      <span id="e_status" class="tlstatus"></span>
      <span class="tlsep">│</span>
      <input class="filter" id="te_q" placeholder="过滤日志事件…" onkeyup="tfApply('te',1)" style="width:auto;flex:1;min-width:90px">
      <label>起 <input type="datetime-local" id="te_from" step="1" onchange="tfApply('te',1)"></label>
      <label>止 <input type="datetime-local" id="te_to" step="1" onchange="tfApply('te',1)"></label>
      <button class="tlbtn" onclick="tfClear('te',1)">清除</button>
      <button class="tlbtn" onclick="tfSort('te')">⇅ 时间正序/倒序</button>
      <span id="te_cnt" class="tlcount"></span>
    </div>
    <div class="tlhint">本页有两类来源，时间范围不同：<b>日志类</b>（Windows 事件日志、PowerShell 脚本块 4104、Linux auth.log/auditd/wtmp）受上方「回溯 N 天」限制；<b>注册表持久记录</b>——USBSTOR（U 盘、移动硬盘）与 WPD（手机、平板等 MTP 设备，不占盘符因而在可移动存储策略的视野之外）——是<b>全量历史，不随天数变化</b>。后者不设时间窗是有意的：一块在时间窗之前插过、之后再没出现的盘，正是「外带完成后被带走」的形态。<br><b>4104 脚本块</b>查的是 PowerShell 脚本<b>正文本体</b>（进程创建 4688 只能看到入口命令行，而恶意逻辑通常全在脚本体内）。这条通道依赖 ScriptBlockLogging 组策略：<b>未开启时本页会出现一条「脚本块日志未开启」的声明</b>——那种情况下的空白是取证盲区，不是「没有可疑脚本」，且补开策略也追不回历史记录。</div>
    <table id="te"><thead><tr><th>风险</th><th>时间</th><th>日志</th><th>事件ID</th><th>含义</th><th>详情</th></tr></thead><tbody>
    {{range .Res.EventLogs}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td class="mono">{{.Time}}</td><td>{{.Channel}}</td><td>{{if .EventID}}{{.EventID}}{{else}}-{{end}}</td>
      <td>{{.Category}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td class="mono">{{.Detail}}</td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.EventLogs}}<div class="empty">无日志事件（Windows：Get-WinEvent 事件日志 + PowerShell 脚本块 4104 + USBSTOR/WPD 外接设备接入历史，读安全日志需管理员；Linux：auth.log 登录/爆破 + bash_history 可疑命令）</div>{{end}}
  </section>

  <section class="pane" id="filetimeline">
    <div class="tlbar">
      <span class="tlcur">采集回溯 <b id="tf_cur">{{if .Days}}{{.Days}}{{else}}7{{end}}</b> 天</span>
      <button class="tlbtn collectbtn" onclick="ftScan(1)">近1天</button>
      <button class="tlbtn collectbtn" onclick="ftScan(7)">近7天</button>
      <button class="tlbtn collectbtn" onclick="ftScan(30)">近30天</button>
      <label>近 <input type="number" id="tf_days" min="1" placeholder="N" style="width:58px" onkeydown="if(event.key==='Enter'){ftScan(parseInt(this.value,10));return false;}"> 天 <button class="tlbtn collectbtn" onclick="ftScan(parseInt(document.getElementById('tf_days').value,10))">采集并查看</button></label>
      <span id="tf_status" class="tlstatus"></span>
      <span class="tlsep">│</span>
      <input class="filter" id="tf_q" placeholder="过滤文件…" onkeyup="tfApply('tf',1)" style="width:auto;flex:1;min-width:90px">
      <label>起 <input type="datetime-local" id="tf_from" step="1" onchange="tfApply('tf',1)"></label>
      <label>止 <input type="datetime-local" id="tf_to" step="1" onchange="tfApply('tf',1)"></label>
      <button class="tlbtn" onclick="tfClear('tf',1)">清除</button>
      <button class="tlbtn" onclick="tfSort('tf')">⇅ 时间正序/倒序</button>
      <span id="tf_cnt" class="tlcount"></span>
    </div>
    {{if .Res.Summary.TimestompCount}}<div class="empty" style="color:var(--high)">⚠ 有 {{.Res.Summary.TimestompCount}} 个文件的时间戳自相矛盾（ATT&amp;CK T1070.006 时间戳篡改）：它们的「修改时间」不可采信，本表与攻击时间线已改按 ctime / 创建时间排列。注意 <span class="mono">find -mtime</span> 一类按 mtime 的排查会漏掉这些文件。</div>{{end}}
    <table id="tf"><thead><tr><th>风险</th><th>修改时间</th><th>距今</th><th>文件</th><th>大小</th><th>属主</th><th>路径</th><th>处置</th></tr></thead><tbody>
    {{range .Res.FileTimeline}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td class="mono">{{.ModTime}}{{if .Timestomp}}<br><span class="reasons">⚠ mtime 不可信<br>{{.TrustSource}} {{.TrustTime}}</span>{{end}}</td>
      <td>{{if .Timestomp}}<span class="reasons">按{{.TrustSource}}算</span>{{else}}{{.Age}}{{end}}</td>
      <td>{{.Name}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td class="mono">{{hsize .Size}}</td>
      <td class="mono">{{.Owner}}</td>
      <td class="mono">{{.Dir}}</td>
      <td><form class="inline" method="post" action="/action/quarantine" onsubmit="return confirm('确认隔离文件 {{.Path}} ？')"><input type="hidden" name="path" value="{{.Path}}"><button class="act" type="submit">隔离</button></form></td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.FileTimeline}}<div class="empty">✓ 近 7 天内未发现可疑落地文件（扫描临时目录 / Web 根 / 用户目录 / 系统 bin / 计划任务目录）</div>{{end}}
  </section>

  <section class="pane" id="weblog">
    <div class="tlbar">
      <span class="tlcur">采集回溯 <b id="w_cur">{{if .Days}}{{.Days}}{{else}}7{{end}}</b> 天</span>
      <button class="tlbtn collectbtn" onclick="wcScan(1)">近1天</button>
      <button class="tlbtn collectbtn" onclick="wcScan(7)">近7天</button>
      <button class="tlbtn collectbtn" onclick="wcScan(30)">近30天</button>
      <label>近 <input type="number" id="w_days" min="1" placeholder="N" style="width:58px" onkeydown="if(event.key==='Enter'){wcScan(parseInt(this.value,10));return false;}"> 天 <button class="tlbtn collectbtn" onclick="wcScan(parseInt(document.getElementById('w_days').value,10))">采集并查看</button></label>
      <span id="w_status" class="tlstatus"></span>
      <span class="tlsep">│</span>
      <input class="filter" id="tw_q" placeholder="过滤 Web 日志…" onkeyup="tfApply('tw',7)" style="width:auto;flex:1;min-width:90px">
      <label>起 <input type="datetime-local" id="tw_from" step="1" onchange="tfApply('tw',7)"></label>
      <label>止 <input type="datetime-local" id="tw_to" step="1" onchange="tfApply('tw',7)"></label>
      <button class="tlbtn" onclick="tfClear('tw',7)">清除</button>
      <button class="tlbtn" onclick="tfSort('tw')">⇅ 时间正序/倒序</button>
      <span id="tw_cnt" class="tlcount"></span>
    </div>
    <table id="tw"><thead><tr><th>风险</th><th>来源 IP</th><th>请求数</th><th>4xx</th><th>路径数</th><th>User-Agent</th><th>代表请求</th><th>最近时间</th><th>处置</th></tr></thead><tbody>
    {{range .Res.WebLogs}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td class="mono">{{.ClientIP}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td>{{.Hits}}</td><td>{{.Bad4xx}}</td><td>{{.Paths}}</td>
      <td class="mono">{{.UserAgent}}</td>
      <td class="mono">{{.SamplePath}}</td>
      <td class="mono">{{.LastTime}}</td>
      <td><form class="inline" method="post" action="/action/ban" onsubmit="return confirm('确认用防火墙封禁 {{.ClientIP}} ？')"><input type="hidden" name="ip" value="{{.ClientIP}}"><button class="act danger" type="submit">封禁IP</button></form></td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.WebLogs}}<div class="empty">✓ 未发现可疑 Web 访问（解析 apache/nginx/IIS access.log；无日志或无可疑来源时为空）</div>{{end}}
  </section>

  <section class="pane" id="timeline">
    <div class="tlbar">
      <span class="tlcur">采集回溯 <b id="tlCur">{{if .Days}}{{.Days}}{{else}}7{{end}}</b> 天</span>
      <button class="tlbtn collectbtn" onclick="tlScan(1)">近1天</button>
      <button class="tlbtn collectbtn" onclick="tlScan(7)">近7天</button>
      <button class="tlbtn collectbtn" onclick="tlScan(30)">近30天</button>
      <label>近 <input type="number" id="tlDays" min="1" placeholder="N" style="width:58px" onkeydown="if(event.key==='Enter'){tlScan(parseInt(this.value,10));return false;}"> 天 <button class="tlbtn collectbtn" onclick="tlScan(parseInt(document.getElementById('tlDays').value,10))">采集并查看</button></label>
      <span id="tlStatus" class="tlstatus"></span>
      <span class="tlsep">│</span>
      <input class="filter" id="tlText" placeholder="过滤…" onkeyup="tlRender()" style="width:auto;flex:1;min-width:90px">
      <label>起 <input type="datetime-local" id="tlFrom" step="1" onchange="tlRender()"></label>
      <label>止 <input type="datetime-local" id="tlTo" step="1" onchange="tlRender()"></label>
      <button class="tlbtn" onclick="tlClear()">清除</button>
      <button class="tlbtn" onclick="tlSort()">⇅ 正序/倒序</button>
      <span id="tlCount" class="tlcount"></span>
    </div>
    <table id="tt"><thead><tr><th>时间</th><th>类别</th><th>风险</th><th>对象</th><th>详情</th></tr></thead><tbody>
    {{range .Res.Timeline}}<tr>
      <td class="mono">{{.Time}}</td>
      <td>{{.Kind}}</td>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td>{{.Summary}}</td>
      <td class="mono">{{.Detail}}</td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.Timeline}}<div class="empty">✓ 无可构成攻击链的时间线事件（聚合文件落地 / Web 攻击 / 日志 / 账号 / 进程的高危·可疑项）</div>{{end}}
  </section>

  <section class="pane" id="cmdhist">
    <div class="tlbar">
      <input class="filter" id="tc_q" placeholder="过滤命令历史…" onkeyup="tfApply('tc',1)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="tc_from" step="1" onchange="tfApply('tc',1)"></label>
      <label>止 <input type="datetime-local" id="tc_to" step="1" onchange="tfApply('tc',1)"></label>
      <button class="tlbtn" onclick="tfClear('tc',1)">清除</button>
      <button class="tlbtn" onclick="tfSort('tc')">⇅ 时间正序/倒序</button>
      <span id="tc_cnt" class="tlcount"></span>
    </div>
    <table id="tc"><thead><tr><th>风险</th><th>时间</th><th>用户</th><th>Shell</th><th>命令</th><th>来源</th></tr></thead><tbody>
    {{range .Res.CmdHistory}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td class="mono">{{if .Time}}{{.Time}}{{else}}—{{end}}</td>
      <td>{{.User}}</td>
      <td>{{.Shell}}</td>
      <td class="mono">{{.Command}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td class="mono">{{.Source}}</td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.CmdHistory}}<div class="empty">✓ 命令历史中未发现可疑命令（解析全用户 bash/zsh/PowerShell 历史）</div>{{end}}
  </section>

  <section class="pane" id="integrity">
    <div class="tlbar">
      <input class="filter" id="ti_q" placeholder="过滤完整性…" onkeyup="tfApply('ti',1)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="ti_from" step="1" onchange="tfApply('ti',1)"></label>
      <label>止 <input type="datetime-local" id="ti_to" step="1" onchange="tfApply('ti',1)"></label>
      <button class="tlbtn" onclick="tfClear('ti',1)">清除</button>
      <button class="tlbtn" onclick="tfSort('ti')">⇅ 时间正序/倒序</button>
      <span id="ti_cnt" class="tlcount"></span>
    </div>
    <table id="ti"><thead><tr><th>风险</th><th>采集时间</th><th>命令路径</th><th>校验工具</th><th>标志位</th><th>处置</th></tr></thead><tbody>
    {{range .Res.Integrity}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td class="mono">{{$.Res.ScanTime}}</td>
      <td class="mono">{{.Path}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td>{{.Tool}}</td>
      <td class="mono">{{.Issue}}</td>
      <td><form class="inline" method="post" action="/action/quarantine" onsubmit="return confirm('确认隔离文件 {{.Path}} ？')"><input type="hidden" name="path" value="{{.Path}}"><button class="act" type="submit">隔离</button></form></td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.Integrity}}<div class="empty">✓ 关键系统命令完整性正常（Linux：rpm -V / dpkg -V 比对；其它平台不适用）</div>{{end}}
  </section>

  <section class="pane" id="rules">
    <div class="tlbar">
      <input class="filter" id="tr_q" placeholder="过滤规则命中…" onkeyup="tfApply('tr',1)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="tr_from" step="1" onchange="tfApply('tr',1)"></label>
      <label>止 <input type="datetime-local" id="tr_to" step="1" onchange="tfApply('tr',1)"></label>
      <button class="tlbtn" onclick="tfClear('tr',1)">清除</button>
      <button class="tlbtn" onclick="tfSort('tr')">⇅ 时间正序/倒序</button>
      <span id="tr_cnt" class="tlcount"></span>
    </div>
    <table id="tr"><thead><tr><th>风险</th><th>采集时间</th><th>规则</th><th>家族</th><th>命中模式</th><th>文件</th><th>处置</th></tr></thead><tbody>
    {{range .Res.RuleHits}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td class="mono">{{$.Res.ScanTime}}</td>
      <td>{{.Rule}}</td><td>{{.Family}}</td>
      <td class="mono">{{.Matched}}</td>
      <td class="mono">{{.Path}}</td>
      <td><form class="inline" method="post" action="/action/quarantine" onsubmit="return confirm('确认隔离文件 {{.Path}} ？')"><input type="hidden" name="path" value="{{.Path}}"><button class="act" type="submit">隔离</button></form></td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.RuleHits}}<div class="empty">✓ 规则引擎未命中（内置 CobaltStrike/Mimikatz/Webshell 等规则；可在概览导入自定义规则）</div>{{end}}
  </section>

  <section class="pane" id="memshell">
    <div class="tlhint">扫描 Java、.NET、PHP、Python、Node 等进程的内存马家族特征及运行时异常。启动参数与行为特征是排查线索，不等于确认入侵。<b>-jvm-attach</b> 枚举 Java 框架组件及其来源，默认不检查字节码篡改；Attach 本身会向目标 JVM 加载 agent，宜使用目标进程的运行账户。<strong>警告：重转换可能撤销一次性 ClassFileTransformer 的修改，改变服务行为并破坏现场证据。</strong>仅在接受风险后，同时加上 <b>-jvm-retransform</b> 显式开启字节码检查；空结果不能排除字节码篡改。也可用 JDK 的 <b>jcmd</b> 下载 JVM 现场快照，快照可能含敏感启动参数，请妥善保管。.NET 可用 <b>-clr-scan</b> 枚举无磁盘程序集。</div>
    <div class="tlbar">
      <input class="filter" id="tm_q" placeholder="过滤内存马扫描…" onkeyup="tfApply('tm',1)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="tm_from" step="1" onchange="tfApply('tm',1)"></label>
      <label>止 <input type="datetime-local" id="tm_to" step="1" onchange="tfApply('tm',1)"></label>
      <button class="tlbtn" onclick="tfClear('tm',1)">清除</button>
      <button class="tlbtn" onclick="tfSort('tm')">⇅ 时间正序/倒序</button>
      <span id="tm_cnt" class="tlcount"></span>
    </div>
    <table id="tm"><thead><tr><th>风险</th><th>扫描时间</th><th>PID</th><th>进程</th><th>命中特征</th><th>动态类(CAFEBABE)</th><th>说明</th><th>操作</th></tr></thead><tbody>
    {{range .Res.MemShell}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td class="mono">{{$.Res.ScanTime}}</td>
      <td>{{.PID}}</td>
      <td class="mono">{{.Name}}{{if .Exe}}<br><span class="reasons">{{.Exe}}</span>{{end}}</td>
      <td class="mono">{{if .Hits}}{{join .Hits}}{{else}}—{{end}}</td>
      <td class="mono">{{.DynClasses}}</td>
      <td>{{.Note}}</td>
      <td>{{if isJVM .Name}}<form class="inline" method="post" action="/action/jcmd-dump"><input type="hidden" name="pid" value="{{.PID}}"><button class="act" type="submit">jcmd 现场采集</button></form>{{end}}</td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.MemShell}}<div class="empty">未发现运行中的可注入运行时进程(java/tomcat/weblogic/jboss、.NET w3wp/iisexpress/dotnet、php、python、node 等)，本机无需扫描内存马；有相应中间件/应用运行时，重扫后这里会列出每个被扫描进程及结果。</div>{{end}}
  </section>

  <section class="pane" id="execart">
    <div class="tlhint">程序执行痕迹及取证上下文：Prefetch 和 UserAssist 记录运行历史；ShimCache、SRUM、快捷方式、下载来源及 NTFS 记录应结合其他证据解读，不能单独用于证明执行。权限问题或采集上限见来源状态。</div>
    <div class="tlbar">
      <input class="filter" id="tx_q" placeholder="过滤执行痕迹…" onkeyup="tfApply('tx',4)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="tx_from" step="1" onchange="tfApply('tx',4)"></label>
      <label>止 <input type="datetime-local" id="tx_to" step="1" onchange="tfApply('tx',4)"></label>
      <button class="tlbtn" onclick="tfClear('tx',4)">清除</button>
      <button class="tlbtn" onclick="tfSort('tx')">⇅ 时间正序/倒序</button>
      <span id="tx_cnt" class="tlcount"></span>
    </div>
    <table id="tx"><thead><tr><th>风险</th><th>来源</th><th>程序 / 文件</th><th>详情</th><th>记录时间</th></tr></thead><tbody>
    {{range .Res.ExecArtifacts}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td>{{.Source}}</td>
      <td class="mono">{{.Name}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td>{{.Detail}}</td>
      <td class="mono">{{.Time}}</td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.ExecArtifacts}}<div class="empty">未输出执行痕迹或取证记录；请查看来源状态，部分来源需要管理员权限。</div>{{end}}
  </section>

  <section class="pane" id="netrecon">
    <div class="tlhint">网络现场快照：DNS、ARP 邻居、本机监听端口；Windows 另查 UDP 端点、IPv4/IPv6 路由及入站 SMB 会话和打开的文件。Linux 从 <span class="mono">/proc/net/*</span> 直接读网络信息，不依赖 ss/netstat。发现隧道接口、备用网关或管理共享不等于入侵，请结合授权配置和其他证据核实。</div>
    <div class="tlbar">
      <input class="filter" id="tnr_q" placeholder="过滤网络快照…" onkeyup="tfApply('tnr',1)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="tnr_from" step="1" onchange="tfApply('tnr',1)"></label>
      <label>止 <input type="datetime-local" id="tnr_to" step="1" onchange="tfApply('tnr',1)"></label>
      <button class="tlbtn" onclick="tfClear('tnr',1)">清除</button>
      <button class="tlbtn" onclick="tfSort('tnr')">⇅ 时间正序/倒序</button>
      <span id="tnr_cnt" class="tlcount"></span>
    </div>
    <table id="tnr"><thead><tr><th>风险</th><th>采集时间</th><th>类型</th><th>值</th><th>详情</th></tr></thead><tbody>
    {{range .Res.NetRecon}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td class="mono">{{$.Res.ScanTime}}</td>
      <td>{{.Kind}}</td>
      <td class="mono">{{.Value}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td class="mono">{{.Detail}}</td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.NetRecon}}<div class="empty">未输出网络快照；请查看来源状态。</div>{{end}}
  </section>

  <section class="pane" id="coverage">
    <div class="tlhint">本次扫描实际覆盖了哪些维度。<b>某个标签页是空的，可能是这台机器确实干净，也可能是那个维度没被执行</b>——两者在界面上长得一样而结论完全相反，所以在这里逐项列出。下结论前先确认对应维度状态为「已执行」：标为「本平台不支持」或「已跳过」的维度不构成任何阴性结论。<br>这份清单只回答「查了哪些维度」，不回答「查的是哪台机器」——后者见页首的运行环境声明。若本工具跑在容器或 WSL 里，下表每一项都会显示「已执行」，而它们描述的全是那个隔离环境内部的情况。</div>
    <table><thead><tr><th>维度</th><th>状态</th><th>条目数</th><th>说明</th></tr></thead><tbody>
    {{range .Res.Coverage}}<tr>
      <td>{{.Dimension}}</td>
      <td><span class="badge {{if .Ran}}b-low{{else if eq .Status "已跳过"}}b-medium{{else}}b-info{{end}}">{{.Status}}</span></td>
      <td class="mono">{{if .Ran}}{{.Count}}{{else}}—{{end}}</td>
      <td class="reasons">{{.Note}}</td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.Coverage}}<div class="empty">本次结果未附采集范围清单（扫描结果可能来自旧版本导入）</div>{{end}}
    {{if .Res.Sources}}
    <h2 style="margin-top:18px">采集源读取明细（{{len .Res.Sources}} 个来源）</h2>
    {{if .Res.SourceHeadline}}<div class="tlhint" style="border-color:#b45309">{{.Res.SourceHeadline}}。下列标为「无权限」「依赖缺失」「触发上限」的来源对应的空白或低计数不代表无异常。</div>{{end}}
    <table id="tsrc"><thead><tr><th>维度</th><th>片段</th><th>采集源</th><th>状态</th><th>计数</th><th>说明</th></tr></thead><tbody>
    {{range .Res.Sources}}<tr>
      <td>{{.Dimension}}</td>
      <td class="reasons">{{.Part}}</td>
      <td class="mono">{{.Source}}</td>
      <td style="white-space:nowrap"><span class="badge {{if eq .Status "已读"}}b-low{{else if eq .Status "未发现"}}b-info{{else if eq .Status "触发上限"}}b-medium{{else}}b-high{{end}}">{{.Status}}</span></td>
      <td class="mono" style="white-space:nowrap">{{if .Count}}{{.Count}}{{else}}—{{end}}</td>
      <td class="reasons">{{.Detail}}</td>
    </tr>{{end}}
    </tbody></table>
    {{end}}
  </section>

  <section class="pane" id="audit">
    <div class="tlhint">本工具在这台机器上执行过的处置动作（结束进程 / 隔离文件 / 封禁 IP / 禁用·删除账号 / 删除服务·计划任务 / 网络隔离）。这些动作会改变系统状态，事后与攻击者的破坏行为难以区分，因此逐条留痕；<b>失败的尝试同样记录</b>，用于说明护栏为什么拦下了某次操作。完整日志：<span class="mono">{{.AuditPath}}</span>（JSON Lines，仅追加，权限 0600）。</div>
    <div class="tlbar">
      <input class="filter" id="tad_q" placeholder="过滤处置记录…" onkeyup="tfApply('tad',1)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="tad_from" step="1" onchange="tfApply('tad',1)"></label>
      <label>止 <input type="datetime-local" id="tad_to" step="1" onchange="tfApply('tad',1)"></label>
      <button class="tlbtn" onclick="tfClear('tad',1)">清除</button>
      <button class="tlbtn" onclick="tfSort('tad')">⇅ 时间正序/倒序</button>
      <span id="tad_cnt" class="tlcount"></span>
    </div>
    <table id="tad"><thead><tr><th>结果</th><th>时间</th><th>动作</th><th>作用对象</th><th>发起来源</th><th>执行身份</th><th>工具版本</th></tr></thead><tbody>
    {{range .Audit}}<tr>
      <td>{{if .OK}}<span class="badge b-info">成功</span>{{else}}<span class="badge b-high">失败</span>{{end}}</td>
      <td class="mono">{{uts .Unix}}</td>
      <td>{{.Action}}{{if .Error}}<br><span class="reasons">{{.Error}}</span>{{end}}</td>
      <td class="mono">{{.Target}}</td>
      <td class="mono">{{.Origin}}</td>
      <td class="mono">{{.Actor}}</td>
      <td class="mono">{{.Version}}</td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Audit}}<div class="empty">尚无处置记录：本工具还没有在这台机器上执行过任何改动系统状态的动作。采集扫描是只读的，不记入此表。</div>{{end}}
  </section>

  <section class="pane" id="diff">
    {{if .Diff.HasPrev}}
      {{if .Diff.NewProcs}}<h2>新增风险进程（{{len .Diff.NewProcs}}）</h2>
      <table><thead><tr><th>风险</th><th>PID</th><th>进程</th><th>路径 / 命令行</th></tr></thead><tbody>
      {{range .Diff.NewProcs}}<tr><td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td><td>{{.PID}}</td><td>{{.Name}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td><td class="mono">{{.Exe}} {{.Cmdline}}</td></tr>{{end}}
      </tbody></table>{{end}}
      {{if .Diff.NewConns}}<h2>新增风险连接（{{len .Diff.NewConns}}）</h2>
      <table><thead><tr><th>风险</th><th>远端</th><th>进程</th></tr></thead><tbody>
      {{range .Diff.NewConns}}<tr><td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td><td class="mono">{{.RemoteAddr}}:{{.RemotePort}}</td><td>{{.ProcessName}}</td></tr>{{end}}
      </tbody></table>{{end}}
      {{if .Diff.NewPersist}}<h2>新增自启 / 持久化（{{len .Diff.NewPersist}}）</h2>
      <table><thead><tr><th>风险</th><th>类型</th><th>名称</th><th>命令</th></tr></thead><tbody>
      {{range .Diff.NewPersist}}<tr><td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td><td>{{.Category}}</td><td>{{.Name}}</td><td class="mono">{{.Command}}</td></tr>{{end}}
      </tbody></table>{{end}}
      {{if .Diff.NewFiles}}<h2>新增落地文件（{{len .Diff.NewFiles}}）</h2>
      <table><thead><tr><th>风险</th><th>时间</th><th>路径</th></tr></thead><tbody>
      {{range .Diff.NewFiles}}<tr><td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td><td class="mono">{{.ModTime}}</td><td class="mono">{{.Path}}</td></tr>{{end}}
      </tbody></table>{{end}}
      {{if .Diff.NewAccts}}<h2>新增账号（{{len .Diff.NewAccts}}）</h2>
      <table><thead><tr><th>风险</th><th>账号</th><th>UID</th></tr></thead><tbody>
      {{range .Diff.NewAccts}}<tr><td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td><td>{{.Username}}</td><td>{{.UID}}</td></tr>{{end}}
      </tbody></table>{{end}}
      {{if not .Diff.Count}}<div class="empty">✓ 较上次扫描无新增风险项</div>{{end}}
    {{else}}<div class="empty">尚无上一次扫描可对比，重新扫描一次后即可看到「新增变化」</div>{{end}}
  </section>
</main>
<footer>本页由 Guardian 纯 Go Web 端实时渲染。处置动作均为高危操作，仅供授权的安全排查与取证留存使用。</footer>
<script>
  document.querySelectorAll('.tab').forEach(function(t){
    t.addEventListener('click',function(){
      document.querySelectorAll('.tab').forEach(function(x){x.classList.remove('active')});
      document.querySelectorAll('section.pane').forEach(function(x){x.classList.remove('active')});
      t.classList.add('active');
      document.getElementById(t.dataset.tab).classList.add('active');
    });
  });
  // 概览统计卡片点击 → 快速跳转到对应标签页
  function goTab(id){ var b=document.querySelector('.tab[data-tab="'+id+'"]'); if(b){ b.click(); window.scrollTo({top:0,behavior:'smooth'}); } }
  // 重扫后按 ?tab=timeline 自动切到对应标签页
  (function(){ var t=new URLSearchParams(location.search).get('tab'); if(t){ var b=document.querySelector('.tab[data-tab="'+t+'"]'); if(b) b.click(); } })();
  // 停止扫描。先改按钮和横幅、再发请求：中断到结果落地之间有十几秒（正在跑的片段
  // 要跑到自然结束，之后还有汇总），这段时间界面若一动不动，用户会当它没反应而去
  // 杀进程——那样丢掉的正是中断本来要保住的那份部分结果。
  function abortScan(btn){
    if(!confirm('确认停止本次扫描？\n\n剩余采集不再执行，已采到的部分仍会汇总成一份完整结构的结果，并在覆盖清单里标注哪些维度没查完。\n\n正在运行的那一项停不下来（会跑到自然结束），所以点下去之后可能还要等十几秒。')) return;
    var m=document.getElementById('scanmsg');
    btn.disabled=true; btn.textContent='正在停止…';
    if(m) m.textContent='■ 已请求停止，正在汇总已采集到的部分…';
    fetch('/scan/abort?ajax=1',{method:'POST',cache:'no-store'}).then(function(r){return r.json();}).then(function(s){
      // 点下去的那一刻扫描可能刚好自己跑完了，那这一下什么都没中断，别谎报「正在停止」。
      if(!s.scanning && m) m.textContent='⟳ 扫描已在此之前完成，页面即将刷新';
    }).catch(function(){
      btn.disabled=false; btn.textContent='■ 停止扫描';
      if(m) m.textContent='✗ 停止请求没有送达，扫描仍在继续（可重试，或在终端按 Ctrl+C）';
    });
  }
  // 后台扫描中：静默轮询状态，完成后只整页刷新「一次」(并保留当前标签)，不再每隔几秒刷屏。
  (function(){
    var scanning = {{if .Scanning}}true{{else}}false{{end}};
    if(!scanning) return;
    var msg=document.getElementById('scanmsg'); var abtn=document.getElementById('abortbtn'); var t0=Date.now();
    var poll=function(){
      fetch('/api/status',{cache:'no-store'}).then(function(r){return r.json();}).then(function(s){
        if(!s.scanning){
          var a=document.querySelector('.tab.active'); var tab=a?a.getAttribute('data-tab'):'';
          location.href = tab ? ('/?tab='+tab) : '/';
          return;
        }
        // 只改 #scanmsg，不动整条横幅：早先这里写的是 bn.textContent=…，
        // 那会把同一个 div 里的停止按钮一起抹掉——功能在，两秒半后按钮就没了。
        if(msg) msg.textContent = s.aborting
          ? '■ 已请求停止，正在汇总已采集到的部分…（正在跑的那一项要跑完，可能还需十几秒）'
          : '⟳ 正在后台扫描…已用 '+Math.round((Date.now()-t0)/1000)+'s（完成后自动刷新一次，期间可正常浏览各标签）';
        // 中断也可能来自另一个浏览器标签页或终端的 Ctrl+C，所以按钮状态跟着服务端走，
        // 而不只在本页点击时才更新。
        if(abtn && s.aborting && !abtn.disabled){ abtn.disabled=true; abtn.textContent='正在停止…'; }
        setTimeout(poll,2500);
      }).catch(function(){ setTimeout(poll,3000); });
    };
    setTimeout(poll,2500);
  })();
  function flt(input,id){
    var f=input.value.toLowerCase();
    document.querySelectorAll('#'+id+' tbody tr').forEach(function(tr){
      tr.style.display = tr.textContent.toLowerCase().indexOf(f)>-1 ? '' : 'none';
    });
  }
  // 通用「时间筛选 + 关键词 + 正倒序」：作用于表格 #id 的第 col 列(时间)。日志审计/文件时间线/Web日志等复用。
  function tfParse(s){ s=(s||'').trim(); if(!s) return null;
    var m=s.match(/^(\d{1,2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})/); // apache/nginx: 10/Oct/2026:13:55:36
    if(m){ var da=new Date(m[1]+' '+m[2]+' '+m[3]+' '+m[4]+':'+m[5]+':'+m[6]); return isNaN(da.getTime())?null:da; }
    var d=new Date(s.replace(' ','T')); if(!isNaN(d.getTime())) return d;
    var d2=new Date(s); return isNaN(d2.getTime())?null:d2; }
  function tfApply(id,col){
    var qe=document.getElementById(id+'_q'); var q=(qe?qe.value:'').toLowerCase();
    var fe=document.getElementById(id+'_from'), te=document.getElementById(id+'_to');
    var from=(fe&&fe.value)?new Date(fe.value):null, to=(te&&te.value)?new Date(te.value):null;
    var rows=document.querySelectorAll('#'+id+' tbody tr'), shown=0;
    rows.forEach(function(tr){ var show=true;
      if(q && tr.textContent.toLowerCase().indexOf(q)<0) show=false;
      if(show && (from||to)){ var d=tfParse(tr.cells[col]?tr.cells[col].textContent:''); if(!d){ show=false; } else { if(from&&d<from)show=false; if(to&&d>to)show=false; } }
      tr.style.display=show?'':'none'; if(show)shown++; });
    var c=document.getElementById(id+'_cnt'); if(c) c.textContent='显示 '+shown+' / '+rows.length+' 条'; }
  function tfClear(id,col){ ['_q','_from','_to'].forEach(function(x){var e=document.getElementById(id+x); if(e)e.value='';}); tfApply(id,col); }
  function tfSort(id){ var tb=document.querySelector('#'+id+' tbody'); if(!tb)return; var rows=Array.prototype.slice.call(tb.rows); rows.reverse(); rows.forEach(function(r){tb.appendChild(r)}); }
  // 攻击时间线：文本过滤 + 时间范围(起止) + 正序/倒序，纯前端作用于当前扫描结果。
  function tlParseTime(s){ s=(s||'').trim(); if(!s) return null; var d=new Date(s.replace(' ','T')); return isNaN(d.getTime())?null:d; }
  function tlRender(){
    var tEl=document.getElementById('tlText'); var q=(tEl?tEl.value:'').toLowerCase();
    var fv=document.getElementById('tlFrom').value, tv=document.getElementById('tlTo').value;
    var from=fv?new Date(fv):null, to=tv?new Date(tv):null;
    var rows=document.querySelectorAll('#tt tbody tr'), shown=0;
    rows.forEach(function(tr){
      var show=true;
      if(q && tr.textContent.toLowerCase().indexOf(q)<0) show=false;
      if(show && (from||to)){
        var d=tlParseTime(tr.cells[0]?tr.cells[0].textContent:'');
        if(d){ if(from && d<from) show=false; if(to && d>to) show=false; }
      }
      tr.style.display=show?'':'none'; if(show) shown++;
    });
    var c=document.getElementById('tlCount'); if(c) c.textContent='显示 '+shown+' / '+rows.length+' 条';
  }
  // 近 N 天：静默触发后端按 N 天重新采集（不跳页、不整页刷新），轮询完成后就地重建时间线表格。
  var tlScanning=false;
  function tlEsc(s){ return (s==null?'':String(s)).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c];}); }
  function tlLabel(r){ return {high:'高危',medium:'可疑',low:'关注',normal:'正常',info:'信息'}[r]||r; }
  function tlBusy(b){ tlScanning=b; document.querySelectorAll('.collectbtn').forEach(function(e){ e.disabled=b; }); }
  function ftHSize(b){ b=+b||0; var u=['B','KB','MB','GB','TB'],i=0; while(b>=1024&&i<u.length-1){b/=1024;i++;} return (i===0?b:b.toFixed(1))+u[i]; }
  function ftFill(tj){
    var tb=document.querySelector('#tf tbody'); if(!tb) return;
    var ev=(tj&&tj.fileTimeline)||[];
    tb.innerHTML = ev.map(function(e){
      var rs=(e.riskReasons&&e.riskReasons.length)?('<br><span class="reasons">'+tlEsc(e.riskReasons.join(' · '))+'</span>'):'';
      var qp=tlEsc(e.path||'');
      return '<tr><td><span class="badge b-'+tlEsc(e.riskLevel)+'">'+tlLabel(e.riskLevel)+'</span></td>'+
        '<td class="mono">'+tlEsc(e.modTime)+'</td><td>'+tlEsc(e.age)+'</td>'+
        '<td>'+tlEsc(e.name)+rs+'</td><td class="mono">'+ftHSize(e.size)+'</td>'+
        '<td class="mono">'+tlEsc(e.owner)+'</td><td class="mono">'+tlEsc(e.dir)+'</td>'+
        '<td><form class="inline" method="post" action="/action/quarantine" onsubmit="return confirm(\'确认隔离该文件？\')"><input type="hidden" name="path" value="'+qp+'"><button class="act" type="submit">隔离</button></form></td></tr>';
    }).join('');
    var c=document.getElementById('tf_cur'); if(c) c.textContent=(tj&&tj.days)?tj.days:7;
    tfApply('tf',1);
  }
  function tlFill(tj){
    var tb=document.querySelector('#tt tbody'); if(!tb) return;
    var ev=(tj&&tj.timeline)||[];
    tb.innerHTML = ev.map(function(e){
      return '<tr><td class="mono">'+tlEsc(e.time)+'</td><td>'+tlEsc(e.kind)+'</td><td><span class="badge b-'+tlEsc(e.riskLevel)+'">'+tlLabel(e.riskLevel)+'</span></td><td>'+tlEsc(e.summary)+'</td><td class="mono">'+tlEsc(e.detail)+'</td></tr>';
    }).join('');
    var cur=document.getElementById('tlCur'); if(cur) cur.textContent=(tj&&tj.days)?tj.days:7;
    tlRender();
  }
  // 通用「近N天」采集：触发后端按 N 天重采，完成后就地重建对应表格（攻击时间线 #tt / 文件时间线 #tf）。
  function gCollect(n, kind, statusId){
    if(!n||isNaN(n)||n<=0){ alert('请输入正确的天数'); return; }
    if(tlScanning) return;
    var st=document.getElementById(statusId);
    tlBusy(true); if(st) st.textContent='⟳ 采集回溯 '+n+' 天中…(后台扫描，约 1–3 分钟，勿关页面)';
    var t0=Date.now();
    fetch('/api/status',{cache:'no-store'}).then(function(r){return r.json();}).then(function(s0){
      var seq0=s0.seq||0;
      fetch('/scan/timeline?days='+n+'&ajax=1',{method:'POST',cache:'no-store'}).then(function(){
        var poll=function(){
          fetch('/api/status',{cache:'no-store'}).then(function(r){return r.json();}).then(function(s){
            var sec=Math.round((Date.now()-t0)/1000);
            if(!((s.seq>seq0) && !s.scanning)){ if(st) st.textContent='⟳ 采集回溯 '+n+' 天中…已用 '+sec+'s'; setTimeout(poll,2000); return; }
            var url = kind==='filetimeline'?'/api/filetimeline.json' : kind==='eventlog'?'/api/eventlog.json' : kind==='weblog'?'/api/weblog.json' : '/api/timeline.json';
            fetch(url,{cache:'no-store'}).then(function(r){return r.json();}).then(function(tj){
              var cnt=0;
              if(kind==='filetimeline'){ ftFill(tj); cnt=(tj.fileTimeline||[]).length; }
              else if(kind==='eventlog'){ ecFill(tj); cnt=(tj.eventLogs||[]).length; }
              else if(kind==='weblog'){ wcFill(tj); cnt=(tj.webLogs||[]).length; }
              else { tlFill(tj); cnt=(tj.timeline||[]).length; }
              var d=(tj&&tj.days)?tj.days:n;
              ['tlCur','tf_cur','e_cur','w_cur'].forEach(function(id){var c=document.getElementById(id); if(c)c.textContent=d;});
              if(st) st.textContent='✓ 已采集回溯 '+d+' 天（用时 '+sec+'s，'+cnt+' 条）'; tlBusy(false);
              setTimeout(function(){ if(st&&st.textContent.indexOf('✓')===0) st.textContent=''; },8000);
            });
          }).catch(function(e){ if(st) st.textContent='状态查询失败: '+e.message; tlBusy(false); });
        };
        setTimeout(poll,2000);
      }).catch(function(e){ if(st) st.textContent='触发采集失败: '+e.message; tlBusy(false); });
    }).catch(function(e){ if(st) st.textContent='状态查询失败: '+e.message; tlBusy(false); });
  }
  function tlScan(n){ gCollect(n,'timeline','tlStatus'); }
  function ftScan(n){ gCollect(n,'filetimeline','tf_status'); }
  function ecScan(n){ gCollect(n,'eventlog','e_status'); }
  function wcScan(n){ gCollect(n,'weblog','w_status'); }
  // 日志审计 #te 就地重建
  function ecFill(tj){
    var tb=document.querySelector('#te tbody'); if(!tb) return;
    var ev=(tj&&tj.eventLogs)||[];
    tb.innerHTML = ev.map(function(e){
      var rs=(e.riskReasons&&e.riskReasons.length)?('<br><span class="reasons">'+tlEsc(e.riskReasons.join(' · '))+'</span>'):'';
      return '<tr><td><span class="badge b-'+tlEsc(e.riskLevel)+'">'+tlLabel(e.riskLevel)+'</span></td>'+
        '<td class="mono">'+tlEsc(e.time)+'</td><td>'+tlEsc(e.channel)+'</td><td>'+(e.eventId?tlEsc(e.eventId):'-')+'</td>'+
        '<td>'+tlEsc(e.category)+rs+'</td><td class="mono">'+tlEsc(e.detail)+'</td></tr>';
    }).join('');
    var c=document.getElementById('e_cur'); if(c) c.textContent=(tj&&tj.days)?tj.days:7;
    tfApply('te',1);
  }
  // Web 日志 #tw 就地重建（含封禁IP按钮）
  function wcFill(tj){
    var tb=document.querySelector('#tw tbody'); if(!tb) return;
    var ev=(tj&&tj.webLogs)||[];
    tb.innerHTML = ev.map(function(e){
      var rs=(e.riskReasons&&e.riskReasons.length)?('<br><span class="reasons">'+tlEsc(e.riskReasons.join(' · '))+'</span>'):'';
      var ip=tlEsc(e.clientIP||'');
      return '<tr><td><span class="badge b-'+tlEsc(e.riskLevel)+'">'+tlLabel(e.riskLevel)+'</span></td>'+
        '<td class="mono">'+ip+rs+'</td><td>'+(e.hits||0)+'</td><td>'+(e.bad4xx||0)+'</td><td>'+(e.paths||0)+'</td>'+
        '<td class="mono">'+tlEsc(e.userAgent)+'</td><td class="mono">'+tlEsc(e.samplePath)+'</td><td class="mono">'+tlEsc(e.lastTime)+'</td>'+
        '<td><form class="inline" method="post" action="/action/ban" onsubmit="return confirm(\'确认用防火墙封禁该 IP？\')"><input type="hidden" name="ip" value="'+ip+'"><button class="act danger" type="submit">封禁IP</button></form></td></tr>';
    }).join('');
    var c=document.getElementById('w_cur'); if(c) c.textContent=(tj&&tj.days)?tj.days:7;
    tfApply('tw',7);
  }
  function tlClear(){ document.getElementById('tlText').value=''; document.getElementById('tlFrom').value=''; document.getElementById('tlTo').value=''; var di=document.getElementById('tlDays'); if(di) di.value=''; tlRender(); }
  function tlSort(){ var tb=document.querySelector('#tt tbody'); if(!tb) return; var rows=Array.prototype.slice.call(tb.rows); rows.reverse(); rows.forEach(function(r){tb.appendChild(r)}); tlRender(); }
</script>
</body>
</html>`
