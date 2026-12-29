package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"guardian/internal/collector"
	"guardian/internal/ioc"
)

// postAbort 发一次「停止扫描」请求并返回响应。
//
// 不带 Origin / Sec-Fetch-Site：csrfGuard 把无来源标记的请求当成非浏览器发起而放行，
// 所以这里能直达 handler。真实浏览器提交时这两个头由浏览器自己带上。
func postAbort(t *testing.T, s *Server) *httptest.ResponseRecorder {
	t.Helper()
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/scan/abort?ajax=1", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /scan/abort 状态码 = %d, want 200；body=%q", rr.Code, rr.Body.String())
	}
	return rr
}

// TestAbortClearsPendingRescan 中断必须同时取消排队中的重扫。
//
// 这是整个功能最容易被改坏的一处，而坏掉之后的表现最容易被当成「没坏」：扫描确实
// 停了，只是半秒后又从头开始了——因为下一轮开头的 resetAbort() 会把中断状态清掉，
// 用户再点「停止」也停不住。屏幕上看起来就是这个按钮完全无效。
func TestAbortClearsPendingRescan(t *testing.T) {
	s := NewServer()
	s.scanning = true
	s.rescanPending = true // 用户此前连点了两次「重新扫描」

	postAbort(t, s)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rescanPending {
		t.Error("中断后 rescanPending 仍为 true：当前扫描一结束就会立刻再扫一轮，" +
			"而新一轮的 resetAbort() 会清掉中断状态——用户按下「停止」，看到的是扫描停了半秒又从头开始，再点也无效")
	}
	if !s.abortReq {
		t.Error("中断后 abortReq 仍为 false：排在 scanMu 后面还没开始的那次扫描不会被拦下")
	}
}

// TestAbortOnIdleServerDoesNotArmAbort 没在扫描时的「停止」不该留下中断意图。
//
// 留下的话，下一次真正的扫描会在 startScan 循环开头被误判成待中断而直接退出，
// 且那时页面上什么提示都没有——用户点「重新扫描」，转一下就回来了，结果还是旧的。
func TestAbortOnIdleServerDoesNotArmAbort(t *testing.T) {
	s := NewServer()

	rr := postAbort(t, s)

	var got struct {
		OK       bool `json:"ok"`
		Scanning bool `json:"scanning"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("解析回执失败: %v；body=%q", err, rr.Body.String())
	}
	if got.Scanning {
		t.Error("空闲服务器的回执报 scanning=true：前端会显示「正在停止…」，而实际上什么都没有在跑")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.abortReq {
		t.Error("空闲时的「停止」也置了 abortReq：下一次扫描会被它无声地吃掉")
	}
}

// TestAbortStopsQueuedScan 在等锁期间按下的「停止」必须拦住那次尚未开始的扫描。
//
// 场景是真实的：/report 的同步扫描正持着 scanMu（分钟级），用户打开首页又触发了一次
// 后台扫描，它卡在 scanMu.Lock() 上。此时页面显示「扫描中」，用户按停止——
// collector.AbortScan() 只打断了持锁的那一个，排队的这次照跑不误，而它开头的
// resetAbort() 会清掉中断状态，于是停不住。所以 startScan 的循环必须自己再查一次。
func TestAbortStopsQueuedScan(t *testing.T) {
	s := NewServer()
	s.scanMu.Lock() // 扮演「另一次扫描正持着锁」

	s.startScan() // 后台 goroutine 就此卡在 scanMu.Lock()
	postAbort(t, s)
	s.scanMu.Unlock() // 前一次扫描结束，排队的这次拿到锁

	// 拦下的话 goroutine 立刻返回，scanning 毫秒级变 false。没拦下则它开始跑一次
	// 全量扫描，这个窗口内 scanning 一直为 true。
	deadline := time.Now().Add(3 * time.Second)
	for {
		s.mu.Lock()
		scanning, hasLast, seq := s.scanning, s.hasLast, s.scanSeq
		s.mu.Unlock()
		if !scanning {
			if hasLast || seq != 0 {
				t.Fatalf("排队中的扫描仍然执行了（hasLast=%v seq=%d）：中断请求只打断了持锁的那次，"+
					"这次不该开始——它一开始就会 resetAbort()，把用户的中断抹掉", hasLast, seq)
			}
			return // 正确：一次都没扫，直接退出
		}
		if time.Now().After(deadline) {
			t.Fatal("排队中的扫描没有被中断请求拦下，3s 后仍在扫描：" +
				"startScan 的循环开头缺少 abortReq 检查，用户在等锁期间按的「停止」被这一轮悄悄吃掉了")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestStatusAbortingRequiresScanning aborting 必须与「正在扫描」取交。
//
// collector 的中断通道一旦 close 就一直是 close 状态（要到下次扫描才重建），
// 单看它会把上一次的中断读成这一次的——新扫描刚开始就显示「正在停止…」，
// 而那个扫描其实好得很。
func TestStatusAbortingRequiresScanning(t *testing.T) {
	s := NewServer()

	aborting := func() bool {
		t.Helper()
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/status", nil))
		var st struct {
			Aborting bool `json:"aborting"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil {
			t.Fatalf("解析 /api/status 失败: %v；body=%q", err, rr.Body.String())
		}
		return st.Aborting
	}

	s.abortReq = true
	s.scanning = false
	if aborting() {
		t.Error("没在扫描却报 aborting=true：上一次的中断被读成了这一次的")
	}

	s.scanning = true
	if !aborting() {
		t.Error("扫描中且已请求停止，却报 aborting=false：界面上按钮一动不动，" +
			"用户会认定它坏了而去杀进程——那样丢掉的正是中断要保住的部分结果")
	}
}

// TestAbortRejectsGET 停止是状态变更，不能由 GET 触发。
//
// 与 /scan 同一个理由：一个 <img src="/scan/abort"> 就能让别人页面里的图片
// 打断你正在跑的取证扫描。
func TestAbortRejectsGET(t *testing.T) {
	s := NewServer()
	s.scanning = true

	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/scan/abort", nil))

	if rr.Code != http.StatusSeeOther {
		t.Errorf("GET /scan/abort 状态码 = %d, want 303（重定向回首页而不执行）", rr.Code)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.abortReq {
		t.Error("GET 请求也中断了扫描：任何第三方页面都能靠一个 img 标签打断本机的取证扫描")
	}
}

// TestScanningPageOffersAbort 扫描中页必须给出出口，且中断后换成说明而不是留个死按钮。
//
// 这个页面上连一份旧结果都没有，除了转圈什么都不显示。撞上断连的网络挂载点时它能
// 转几十分钟，在此之前唯一的出路是杀进程——那样连已经跑完的十几个维度一起丢掉。
func TestScanningPageOffersAbort(t *testing.T) {
	page := scanningPage(false)
	if !strings.Contains(page, `action="/scan/abort"`) {
		t.Error("扫描中页没有「停止扫描」表单：页面卡住时用户唯一的出路又变回杀进程了")
	}
	if !strings.Contains(page, `method="post"`) {
		t.Error("停止表单不是 POST：GET 触发的写操作会被 csrfGuard 之外的任何页面利用")
	}

	page = scanningPage(true)
	if strings.Contains(page, `action="/scan/abort"`) {
		t.Error("已在中断中却仍显示「停止扫描」按钮：再点一次毫无作用，只会让人以为第一次没生效")
	}
	if !strings.Contains(page, "已请求停止") {
		t.Error("中断进行中的页面没有说明：正在跑的片段停不下来，圈还在转，" +
			"不解释这一点用户会判定按钮坏了")
	}
}

// TestScanBannerKeepsAbortButtonOutsidePolledSpan 按钮必须待在轮询脚本会覆写的区域之外。
//
// 轮询每 2.5 秒更新一次横幅文字。早先那份代码写的是 bn.textContent=…，作用于整条
// banner——功能完全正确，但按钮会在两秒半后被那次赋值一起抹掉。所以这里断言的是
// 结构：文字装在 #scanmsg 里，span 闭合之后才是按钮。
func TestScanBannerKeepsAbortButtonOutsidePolledSpan(t *testing.T) {
	body := renderScanningDashboard(t)

	iSpan := strings.Index(body, `id="scanmsg"`)
	iBtn := strings.Index(body, `id="abortbtn"`)
	if iSpan < 0 {
		t.Fatal(`横幅里没有 id="scanmsg"：轮询脚本只能去覆写整条 banner，那会连按钮一起抹掉`)
	}
	if iBtn < 0 {
		t.Fatal(`扫描中的首页没有 id="abortbtn"：后台重扫卡住时页面上没有任何出口`)
	}
	iClose := strings.Index(body[iSpan:], "</span>")
	if iClose < 0 {
		t.Fatal("#scanmsg 没有闭合标签，无法确认按钮在覆写区域之外")
	}
	if iSpan+iClose > iBtn {
		t.Error("停止按钮落在 #scanmsg 里面：轮询脚本每 2.5 秒覆写一次那个 span，" +
			"按钮会在扫描开始两秒半后从页面上消失")
	}
}

// renderScanningDashboard 渲染一份「已有结果 + 后台正在重扫」状态的首页。
func renderScanningDashboard(t *testing.T) string {
	t.Helper()
	page := buildPage(collector.ScanResult{}, ioc.Stats{})
	page.Scanning = true
	var sb strings.Builder
	if err := dashboardTmpl.Execute(&sb, page); err != nil {
		t.Fatalf("渲染首页模板失败: %v", err)
	}
	return sb.String()
}

// TestAbortStopsQueuedTimelineRescan 「近 N 天」快速路径也要拦下等锁期间按的「停止」。
//
// 与 TestAbortStopsQueuedScan 同一个场景、同一个原因，只是入口不同：快速路径开头同样
// 会 resetAbort()（不重置的话，用户中断过一次之后，往后每次拖动天数滑块都会立刻
// 「全部片段因中断未执行」，产出一份三个维度全空的结果覆盖掉原来那份好的），所以它同样
// 必须在拿到 scanMu 之后自己再查一次 abortReq。
//
// 单独钉一条而不是指望上一条覆盖：这两个入口的代码是分开的，改坏一个另一个照样绿。
func TestAbortStopsQueuedTimelineRescan(t *testing.T) {
	s := NewServer()
	s.hasLast = true // 有基线结果，否则快速路径会退化成完整扫描
	s.last = collector.ScanResult{Host: collector.HostInfo{Hostname: "srv-01"}}
	s.scanMu.Lock() // 扮演「另一次扫描正持着锁」

	s.startTimelineRescan(7) // 后台 goroutine 就此卡在 scanMu.Lock()
	postAbort(t, s)
	s.scanMu.Unlock()

	deadline := time.Now().Add(3 * time.Second)
	for {
		s.mu.Lock()
		scanning, seq := s.scanning, s.scanSeq
		s.mu.Unlock()
		if !scanning {
			if seq != 0 {
				t.Fatalf("排队中的快速重采仍然执行了（seq=%d）：它开头的 resetAbort() 会抹掉用户的中断，"+
					"于是「停止」按下去之后又跑了一轮，再按也停不住", seq)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("排队中的快速重采没有被中断请求拦下，3s 后仍在跑：" +
				"startTimelineRescan 缺少 abortReq 检查")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
