package web

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"guardian/internal/action"
	"guardian/internal/collector"
)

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
