// Package web 提供 Guardian 的纯 Go Web 端：用 net/http + html/template 渲染
// 与桌面端一致的暗色应急仪表盘，无 CGO、单文件、可在无图形界面的服务器上通过
// `guardian -serve` 启动，再用浏览器（或 SSH 端口转发）访问。
//
// 扫描在后台 goroutine 异步执行（首屏不阻塞）；处置动作（结束进程 / 隔离文件 /
// 封禁 IP / 禁用·删除账号 / 删除服务·计划任务）通过 POST + 前端 confirm 二次确认。
package web

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"guardian/action"
	"guardian/ioc"
	"guardian/model"
	"guardian/scan"
)

// Server 持有一次扫描的缓存、扫描状态与已导入的 IOC。
type Server struct {
	mu            sync.Mutex
	scanMu        sync.Mutex // 串行化实际扫描：避免并发 ScanAll 互相争用（如同时 Get-WinEvent 读事件日志服务导致漏数据）
	scanAll       func(scan.ScanOptions) model.ScanResult
	scanOptions   scan.ScanOptions
	iocSet        ioc.Set
	allowSet      ioc.Set
	last          model.ScanResult
	prev          model.ScanResult
	hasLast       bool
	hasPrev       bool
	authToken     string
	scanning      bool
	scanDays      int  // 采集回溯天数，0 = 跟随 collector 的默认值；由 /scan?days=N 设置（不复述天数，那个默认值只有 normDays 一个出处）
	rescanPending bool // 扫描进行中又收到新扫描请求 → 当前扫描结束后再扫一次（采用最新 scanDays）
	scanSeq       int  // 每完成一次扫描自增；前端据此判断"触发之后是否有新结果"
	// abortReq 用户按下「停止扫描」。
	//
	// 与 scan.AbortScan() 各管一段，缺一不可：那边管「正在跑的这次扫描别再启动
	// 新片段」，这边管「本进程别再自动开下一次扫描」。只调 AbortScan 的话，被中断的
	// 那次一结束，startScan 的循环立刻转下一轮，而下一轮开头的 resetAbort() 会把中断
	// 状态抹掉——用户看到的是扫描停了半秒又从头开始，再点一次同样无效。
	abortReq bool
}

// NewServer 创建一个 Web 服务实例。
func NewServer() *Server {
	return &Server{scanAll: func(opt scan.ScanOptions) model.ScanResult {
		return *scan.ScanAllWith(opt)
	}}
}

func (s *Server) scanWithGuard(opt scan.ScanOptions) model.ScanResult {
	res := s.scanAll(opt)
	if res.Industrial != nil && res.Industrial.Detected {
		action.SetOTGuard(true, "Web 扫描识别为 "+res.Industrial.HostRole)
	}
	return res
}

// SetScanOptions 设置 Web 扫描使用的采集选项。
func (s *Server) SetScanOptions(opt scan.ScanOptions) {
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
	mux.HandleFunc("/api/path.json", s.handlePathJSON)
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

// Run 在 addr 上启动 HTTP 服务（阻塞）。
func (s *Server) Run(addr string) error {
	return s.RunTLS(addr, nil)
}

// RunTLS 在 addr 上启动 HTTP（tlsCfg==nil）或 HTTPS 服务（阻塞）。
func (s *Server) RunTLS(addr string, tlsCfg *tls.Config) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		// /report 与 /api/scan.json 首次访问会同步跑一次全量扫描（全盘文件时间线 + 内存马 +
		// YARA），大机器上远超两分钟；超时太短会让客户端拿到被截断的报告。
		WriteTimeout: 30 * time.Minute,
		IdleTimeout:  120 * time.Second,
	}
	if tlsCfg == nil {
		return srv.ListenAndServe()
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return srv.Serve(tls.NewListener(ln, tlsCfg))
}
