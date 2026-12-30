package web

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"

	"guardian/collector/memshell"
	"guardian/feed"
	"guardian/ioc"
	"guardian/rules"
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
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	format, source, data, err := readRuleUpload(w, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var count int
	var issues []rules.Issue
	var sigma []*rules.Sigma
	var yara []*rules.YARA
	switch format {
	case "sigma":
		sigma, issues = rules.ParseSigma(source, data)
		count = len(sigma)
	case "yara":
		yara, issues = rules.ParseYARA(source, data)
		count = len(yara)
	case "legacy":
	default:
		http.Error(w, "未知规则格式；请选择 Sigma、YARA 或简化格式", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	next := rules.Imported{}
	if s.scanOptions.ImportedRules != nil {
		next = *s.scanOptions.ImportedRules
	}
	switch format {
	case "sigma":
		next.Sigma, next.SigmaIssues = sigma, issues
		s.scanOptions.ImportedRules = &next
	case "yara":
		next.YARA, next.YARAIssues = yara, issues
		s.scanOptions.ImportedRules = &next
	case "legacy":
		memshell.SetExtraRulesText(string(data))
	}
	s.hasLast = false
	s.mu.Unlock()
	s.startScan()
	v := url.Values{}
	if format != "legacy" {
		v.Set("msg", fmt.Sprintf("%s 导入：支持 %d 条，跳过 %d 项（详见来源状态）", strings.ToUpper(format), count, len(issues)))
	}
	http.Redirect(w, r, "/?"+v.Encode(), http.StatusSeeOther)
}

func readRuleUpload(w http.ResponseWriter, r *http.Request) (format, source string, data []byte, err error) {
	r.Body = http.MaxBytesReader(w, r.Body, 3*rules.MaxRuleFile+(64<<10))
	source = "Web /rules"
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		if err = r.ParseMultipartForm(rules.MaxRuleFile); err != nil {
			return
		}
		defer r.MultipartForm.RemoveAll()
		f, h, fileErr := r.FormFile("file")
		if fileErr == nil {
			defer f.Close()
			source = filepath.Base(h.Filename)
			data, err = io.ReadAll(io.LimitReader(f, rules.MaxRuleFile+1))
			if err != nil {
				return
			}
		} else if fileErr != http.ErrMissingFile {
			err = fileErr
			return
		}
	} else if err = r.ParseForm(); err != nil {
		return
	}
	if data == nil {
		data = []byte(r.FormValue("rules"))
	}
	if len(data) > rules.MaxRuleFile {
		err = fmt.Errorf("规则文件超过 %d 字节", rules.MaxRuleFile)
		return
	}
	format = r.FormValue("format")
	if format == "" || format == "auto" {
		switch strings.ToLower(filepath.Ext(source)) {
		case ".yaml", ".yml":
			format = "sigma"
		case ".yar", ".yara":
			format = "yara"
		case "":
			format = "legacy"
			if source != "Web /rules" {
				format = ""
			}
		case ".txt":
			format = "legacy"
		default:
			format = ""
		}
	}
	return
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
