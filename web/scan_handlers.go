package web

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"guardian/collector/shared"
	"guardian/ioc"
	"guardian/model"
	"guardian/scan"
)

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

			res := s.scanWithGuard(opt)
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
		fresh := scan.RescanTimelineDims(opt)
		// 仅对新采集的这几维做 IOC/白名单标注（避免重复标注已注解的其它维度）
		if !set.Empty() || !allow.Empty() {
			tmp := model.ScanResult{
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
		scan.ApplyTimelineRescan(&res, fresh, opt)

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
func (s *Server) ensureResult() model.ScanResult {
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

	res := s.scanWithGuard(opt)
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
			d = shared.ClampTimelineDays(d)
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
			d = shared.ClampTimelineDays(d)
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
		scan.AbortScan()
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
	return s.scanning && (s.abortReq || scan.ScanAborted())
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
func (s *Server) handlePathJSON(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	graph := s.last.IntrusionPath
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(graph)
}

func (s *Server) handleTimelineJSON(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	tl := s.last.Timeline
	days := s.scanDays
	s.mu.Unlock()
	if tl == nil {
		tl = []model.TimelineEvent{}
	}
	w.Header().Set("Content-Type", "application/json")
	b, _ := json.Marshal(struct {
		Days     int                   `json:"days"`
		Timeline []model.TimelineEvent `json:"timeline"`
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
		ft = []model.FileTimelineItem{}
	}
	w.Header().Set("Content-Type", "application/json")
	b, _ := json.Marshal(struct {
		Days         int                      `json:"days"`
		FileTimeline []model.FileTimelineItem `json:"fileTimeline"`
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
		el = []model.EventLogItem{}
	}
	w.Header().Set("Content-Type", "application/json")
	b, _ := json.Marshal(struct {
		Days      int                  `json:"days"`
		EventLogs []model.EventLogItem `json:"eventLogs"`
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
		wl = []model.WebLogItem{}
	}
	w.Header().Set("Content-Type", "application/json")
	b, _ := json.Marshal(struct {
		Days    int                `json:"days"`
		WebLogs []model.WebLogItem `json:"webLogs"`
	}{days, wl})
	_, _ = w.Write(b)
}
