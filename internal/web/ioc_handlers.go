package web

import (
	"fmt"
	"net/http"
	"net/url"

	"guardian/internal/collector"
	"guardian/internal/feed"
	"guardian/internal/ioc"
)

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
