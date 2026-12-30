package scan

import (
	"fmt"
	"net/url"
	"path"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"guardian/collector/shared"
	"guardian/model"
)

const pathWindow = 30 * 60

var pathStages = [...]struct{ id, label string }{
	{model.PathEntry, "入口"}, {model.PathPayload, "载荷/木马"}, {model.PathExecution, "执行"},
	{model.PathPersistence, "持久化/后门"}, {model.PathImpact, "外联/影响"},
}

const (
	pathEntry = iota
	pathPayload
	pathExecution
	pathPersistence
	pathImpact
)

type pathFinding struct {
	model.PathNode
	stage      int
	file       string
	cwd        string
	name       string
	command    string
	user       string
	pid, ppid  int32
	event      *model.EventLogItem
	win        *model.WindowsEventEvidence
	winTask    bool
	iisTimes   []int64
	iisCommand string
}

// BuildIntrusionPath links observations from one scan. Even a direct link
// identifies a shared observable, not proof that one event caused another.
func BuildIntrusionPath(res *model.ScanResult) *model.IntrusionPathGraph {
	g := &model.IntrusionPathGraph{
		Nodes: []model.PathNode{}, Edges: []model.PathEdge{}, Gaps: []model.PathGap{}, Chains: []model.IntrusionChain{},
	}
	if res == nil {
		g.Summary = "无扫描数据，无法还原入侵路径。"
		return g
	}
	findings := pathFindings(res)
	for _, f := range findings {
		g.Nodes = append(g.Nodes, f.PathNode)
	}
	routes, groups, omitted := linkPathFindings(g, findings, res.Connections, corrWindows(res))
	linked := make(map[string]bool)
	for _, e := range g.Edges {
		linked[e.From], linked[e.To] = true, true
	}
	g.Nodes = g.Nodes[:0]
	for _, f := range findings {
		if linked[f.ID] || (f.win == nil && pathRisk(f.RiskLevel)) {
			g.Nodes = append(g.Nodes, f.PathNode)
		}
	}
	g.Gaps = pathGaps(res, findings, routes)
	for stage, count := range omitted {
		if count > 0 {
			s := pathStages[stage]
			g.Gaps = append(g.Gaps, model.PathGap{Stage: s.id, StageLabel: s.label, Between: s.label,
				MissingSources: []string{"Windows 历史事件关联上限"},
				Reason:         fmt.Sprintf("Windows 历史事件关联达到上限；省略 %d 条关联。", count),
				Impact:         "部分关联未在路径图中显示。"})
		}
	}
	groupIndex := make(map[int]int)
	for _, chain := range routes {
		ids := make([]string, 0, len(chain))
		for _, i := range chain {
			ids = append(ids, findings[i].ID)
		}
		group := groups[chain[0]]
		if i, ok := groupIndex[group]; ok {
			g.Chains[i].Branches = append(g.Chains[i].Branches, ids)
		} else {
			groupIndex[group] = len(g.Chains)
			g.Chains = append(g.Chains, model.IntrusionChain{NodeIDs: ids})
		}
	}
	if len(g.Chains) == 0 {
		g.Summary = fmt.Sprintf("未发现同时具备高危线索和跨阶段证据的入侵路径；%d 处采集盲区。", len(g.Gaps))
	} else {
		g.Summary = fmt.Sprintf("发现 %d 组有跨阶段证据支持的关联路径（不代表确认入侵）；%d 处断链/采集盲区。", len(g.Chains), len(g.Gaps))
	}
	return g
}

func pathFindings(r *model.ScanResult) []pathFinding {
	var out []pathFinding
	add := func(f pathFinding, kind, label, timestamp string, unix int64, risk model.RiskLevel, source, detail string, reasons []string) {
		if unix == 0 {
			if t, ok := shared.ParseFlexTimeInLocation(timestamp, time.Local); ok {
				unix = t.Unix()
			}
		} else if timestamp == "" {
			timestamp = time.Unix(unix, 0).Format(time.RFC3339)
		}
		evidence := []model.PathEvidence{{Source: source, Detail: detail}}
		for _, reason := range reasons {
			evidence = append(evidence, model.PathEvidence{Source: source, Detail: reason})
		}
		f.PathNode = model.PathNode{
			ID: fmt.Sprintf("N%d", len(out)+1), Stage: pathStages[f.stage].id, StageLabel: pathStages[f.stage].label,
			Kind: kind, Label: label, Time: timestamp, Unix: unix, RiskLevel: risk, Evidence: evidence,
		}
		out = append(out, f)
	}
	for _, w := range r.WebLogs {
		if pathRisk(w.RiskLevel) && shared.WebFloodReason(w.RiskReasons) == "" {
			source := firstPathValue(w.SampleSource, w.Source)
			f := pathFinding{stage: pathEntry, file: pathRequest(w.SamplePath), iisTimes: w.IISRequestTimes}
			if len(f.iisTimes) != 0 {
				if uri, err := url.Parse(w.SamplePath); err == nil {
					f.iisCommand = uri.Query().Get("cmd")
				}
			}
			add(f, "WebLog", w.ClientIP+" "+w.SamplePath,
				w.SampleTime, 0, w.RiskLevel, source, "来源 IP："+w.ClientIP+"；请求样本："+w.SamplePath, w.RiskReasons)
		}
	}
	for i := range r.EventLogs {
		e := &r.EventLogs[i]
		if e.WindowsEvidence != nil {
			continue
		}
		category := strings.ToLower(e.Category)
		if pathRisk(e.RiskLevel) && e.Channel != "correlation" &&
			(len(e.LoginFailures) != 0 || e.EventID == 4624 || e.EventID == 4625 ||
				strings.Contains(category, "登录") || strings.Contains(category, "爆破") ||
				strings.Contains(category, "web") || strings.Contains(category, "中间件日志") ||
				strings.Contains(category, "login") || strings.Contains(category, "brute")) {
			add(pathFinding{stage: pathEntry, event: e}, "EventLog", e.Category,
				e.Time, 0, e.RiskLevel, e.Channel, e.Detail, e.RiskReasons)
		}
	}
	for _, f := range r.FileTimeline {
		if !pathRisk(f.RiskLevel) || f.Path == "" {
			continue
		}
		timestamp, unix, detail := f.ModTime, f.ModUnix, f.Path
		if f.Timestomp {
			timestamp, unix = f.TrustTime, f.TrustUnix
			detail += "；mtime 不可信：" + f.ModTime + "；替代时间来源：" + f.TrustSource
		}
		add(pathFinding{stage: pathPayload, file: f.Path, user: f.Owner}, "FileTimeline", f.Path, timestamp, unix,
			f.RiskLevel, model.DimFileTimeline, detail, f.RiskReasons)
	}
	for _, f := range r.RuleHits {
		if pathRisk(f.RiskLevel) && f.Path != "" {
			add(pathFinding{stage: pathPayload, file: f.Path}, "RuleHit", f.Path, "", 0,
				f.RiskLevel, model.DimRules, f.Rule+"："+f.Matched, nil)
		}
	}
	for _, m := range r.MemShell {
		if pathRisk(m.RiskLevel) {
			add(pathFinding{stage: pathPayload, file: m.Exe, pid: m.PID}, "MemShell",
				fmt.Sprintf("%s (PID %d)", m.Name, m.PID), "", 0, m.RiskLevel, model.DimMemShell, m.Note, m.Hits)
		}
	}
	parents := make(map[int32]bool)
	for _, p := range r.Processes {
		if pathRisk(p.RiskLevel) && p.PPID > 1 && p.PID != 1 {
			parents[p.PPID] = true
		}
	}
	for _, p := range r.Processes {
		if pathRisk(p.RiskLevel) || pathDownstreamRisk(p.RiskLevel) || parents[p.PID] {
			var unix int64
			if p.CreateTime > 0 {
				unix = time.UnixMilli(p.CreateTime).Unix()
			}
			detail := fmt.Sprintf("PID=%d PPID=%d；%s；%s", p.PID, p.PPID, p.Exe, p.Cmdline)
			if p.Cwd != "" {
				detail += "；CWD=" + p.Cwd
			}
			add(pathFinding{stage: pathExecution, file: p.Exe, cwd: p.Cwd, name: p.Name, command: p.Cmdline, user: p.Username, pid: p.PID, ppid: p.PPID},
				"Process", fmt.Sprintf("%s (PID %d)", p.Name, p.PID), "", unix,
				p.RiskLevel, model.DimProcess, detail, p.RiskReasons)
		}
	}
	for i := range r.CmdHistory {
		c := &r.CmdHistory[i]
		if pathRisk(c.RiskLevel) {
			add(pathFinding{stage: pathExecution, command: c.Command}, "CmdHistory",
				c.User+"："+c.Command, c.Time, 0, c.RiskLevel, c.Source, c.Command, c.RiskReasons)
		}
	}
	for _, a := range r.ExecArtifacts {
		if pathRisk(a.RiskLevel) {
			add(pathFinding{stage: pathExecution, file: a.Name}, "ExecArtifact",
				a.Name, a.Time, 0, a.RiskLevel, a.Source, a.Detail, a.RiskReasons)
		}
	}
	for _, p := range r.Persistence {
		if !pathRisk(p.RiskLevel) && (!pathDownstreamRisk(p.RiskLevel) || p.Category == "Webshell") {
			continue
		}
		f := pathFinding{stage: pathPersistence, file: p.Location, command: p.Command, user: p.User,
			winTask: p.Category == "计划任务"}
		kind := "Persistence"
		if p.Category == "Webshell" {
			f.stage, f.file, kind = pathPayload, p.Command, "Webshell"
		}
		add(f, kind, p.Name, "", p.ModUnix, p.RiskLevel, model.DimPersistence,
			p.Category+"；"+p.Location+"；"+p.Command, p.RiskReasons)
	}
	for _, a := range r.Accounts {
		if pathRisk(a.RiskLevel) {
			add(pathFinding{stage: pathPersistence, user: a.Username}, "Account", a.Username,
				a.LastChange, 0, a.RiskLevel, model.DimAccounts, fmt.Sprintf("UID=%d；%s", a.UID, a.HomeDir), a.RiskReasons)
		}
	}
	for _, c := range r.Connections {
		activePeer := c.RemoteAddr != "" && c.RemotePort > 0
		listening := c.Status == "LISTEN" && c.LocalPort > 0
		if pathRisk(c.RiskLevel) || (pathDownstreamRisk(c.RiskLevel) && c.PID > 0 && (activePeer || listening)) {
			label := fmt.Sprintf("%s %s:%d", c.Proto, c.RemoteAddr, c.RemotePort)
			detail := fmt.Sprintf("PID=%d；%s:%d → %s", c.PID, c.LocalAddr, c.LocalPort, label)
			if !activePeer && listening {
				label = fmt.Sprintf("%s %s:%d (%s)", c.Proto, c.LocalAddr, c.LocalPort, c.Status)
				detail = fmt.Sprintf("PID=%d；%s", c.PID, label)
			}
			add(pathFinding{stage: pathImpact, pid: c.PID}, "Connection", label, "", 0, c.RiskLevel,
				model.DimNetwork, detail, c.RiskReasons)
		}
	}
	if corrWindows(r) {
		addWindowsPathFindings(r.EventLogs, add)
	}
	return out
}

func pathRisk(l model.RiskLevel) bool { return l == model.RiskHigh || l == model.RiskMedium }

func pathDownstreamRisk(l model.RiskLevel) bool { return l == model.RiskInfo || l == model.RiskLow }

func firstPathValue(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func pathRequest(sample string) string {
	u, err := url.Parse(sample)
	if err != nil || !strings.HasPrefix(u.Path, "/") {
		return ""
	}
	return u.Path
}

func pathNormalize(s string, windows bool) string {
	s = strings.ReplaceAll(s, "\\", "/")
	if windows {
		s = strings.ToLower(s)
	}
	return s
}

func pathToken(context, value string, windows bool) bool {
	return pathTokenWithSlash(context, value, windows, true)
}

func pathTokenWithSlash(context, value string, windows, allowLeadingSlash bool) bool {
	if value == "" {
		return false
	}
	context, value = pathNormalize(context, windows), pathNormalize(value, windows)
	word := func(r rune) bool {
		return unicode.IsLetter(r) || unicode.IsNumber(r) || strings.ContainsRune("_.:@-$%+", r)
	}
	for offset := 0; offset < len(context); {
		i := strings.Index(context[offset:], value)
		if i < 0 {
			break
		}
		i += offset
		end := i + len(value)
		before, _ := utf8.DecodeLastRuneInString(context[:i])
		after, _ := utf8.DecodeRuneInString(context[end:])
		if !word(before) && !word(after) && after != '/' && (before != '/' || (allowLeadingSlash && !strings.Contains(value, "/"))) {
			return true
		}
		offset = i + 1
	}
	return false
}

func pathAbsolute(normalized string, windows bool) bool {
	return path.IsAbs(normalized) || (windows && len(normalized) >= 3 &&
		normalized[0] >= 'a' && normalized[0] <= 'z' && normalized[1:3] == ":/")
}

func pathReference(executable, command, file string, windows bool) string {
	if file == "" {
		return ""
	}
	if pathToken(executable, file, windows) || pathToken(command, file, windows) {
		return file
	}
	normalized := path.Clean(pathNormalize(file, windows))
	absolute := pathAbsolute(normalized, windows)
	base := path.Base(normalized)
	exe := path.Clean(pathNormalize(executable, windows))
	if exe == normalized || pathToken(command, normalized, windows) {
		return file
	}
	if absolute {
		for _, arg := range pathCommandFields(pathNormalize(command, windows)) {
			if pathAbsolute(arg, windows) && path.Clean(arg) == normalized {
				return file
			}
		}
	}
	if absolute && pathAbsolute(exe, windows) && path.Base(exe) == base {
		return ""
	}
	if pathTokenWithSlash(executable, base, windows, !absolute) || pathTokenWithSlash(command, base, windows, !absolute) {
		return base
	}
	return ""
}

func pathEventLink(e *model.EventLogItem, b pathFinding, ips []string, windows bool) (string, string) {
	if b.stage != pathExecution && b.stage != pathPersistence {
		return "", ""
	}
	if b.Kind == "CmdHistory" {
		return "", ""
	}
	identity := shared.EventLoginIdentity(e.Detail)
	for _, ip := range ips {
		if identity.IP.String() == ip || pathToken(e.Detail, ip, false) {
			return "event-ip", "日志与进程连接记录的 IP 相同：" + ip
		}
		for _, fail := range e.LoginFailures {
			if fail.Identity.IP.String() == ip {
				return "event-ip", "登录失败聚合与进程连接记录的 IP 相同：" + ip
			}
		}
	}
	if b.user != "" {
		if identity.User != "" && pathNormalize(identity.User, windows) == pathNormalize(b.user, windows) {
			return "event-user", "登录日志与对象的账号相同：" + b.user
		}
		for _, fail := range e.LoginFailures {
			if pathNormalize(fail.Identity.User, windows) == pathNormalize(b.user, windows) {
				return "event-user", "登录失败聚合与对象的账号相同：" + b.user
			}
		}
		if pathToken(e.Detail, b.user, windows) {
			return "event-user", "日志提及对象的账号：" + b.user
		}
	}
	for _, value := range []string{b.file, b.command} {
		if pathToken(e.Detail, value, windows) {
			return "event-path", "日志引用对象的路径或命令：" + value
		}
	}
	return "", ""
}

func directPathLink(a, b pathFinding, ips []string, windows bool) (string, string) {
	if windows && (a.win != nil || b.win != nil) {
		if a.Kind == "WindowsLogon" && pathRisk(a.RiskLevel) && b.Kind == "Process" {
			if a.Unix <= 0 || b.Unix < a.Unix {
				return "", ""
			}
			if b.Unix-a.Unix <= pathWindow {
				return pathEventLink(a.event, b, ips, windows)
			}
			_, peer := shared.WinLogonIdentity(a.event.Detail)
			if peer.IsValid() && slices.ContainsFunc(ips, func(ip string) bool { return shared.CorrelationIP(ip) == peer }) {
				return "event-ip", "日志与进程连接记录的 IP 相同：" + peer.String()
			}
			return "", ""
		}
		return windowsPathLink(a, b)
	}
	if windows && a.Kind == "FileTimeline" && b.winTask {
		file := pathNormalize(a.file, true)
		if windowsAbsoluteFile(file) && windowsFilePath(file) == windowsFilePath(pathNormalize(b.file, true)) {
			return "windows-task-file", "任务配置与文件时间线引用同一任务文件：" + a.file
		}
	}
	switch {
	case a.Kind == "WebLog" && (b.Kind == "Webshell" || b.Kind == "FileTimeline" || b.Kind == "RuleHit"):
		req, file := pathNormalize(a.file, windows), pathNormalize(b.file, windows)
		if req != "" && file != "" && path.Base(req) == path.Base(file) {
			return "web-file", "请求路径与文件名相同；不能据此判定上传：" + path.Base(file)
		}
	case a.Kind == "EventLog":
		return pathEventLink(a.event, b, ips, windows)
	case a.Kind == "Process" && b.Kind == "Process":
		if a.pid > 0 && b.ppid == a.pid && a.pid != b.pid &&
			(a.Unix == 0 || b.Unix == 0 || a.Unix <= b.Unix) {
			return "parent-process", fmt.Sprintf("父进程 PID = 子进程 PPID = %d", a.pid)
		}
	case a.stage == pathPayload && (b.Kind == "Process" || b.Kind == "ExecArtifact"):
		if a.Kind == "MemShell" && b.Kind == "Process" && a.pid > 0 && a.pid == b.pid {
			return "payload-process", fmt.Sprintf("内存马与进程的 PID 相同：%d", a.pid)
		}
		if name := pathReference(b.file, b.command, a.file, windows); name != "" {
			if b.Kind == "ExecArtifact" {
				return "payload-exec-artifact", "程序执行记录引用载荷：" + name
			}
			return "payload-process", "进程命令行或可执行文件引用载荷：" + name
		}
	case (a.Kind == "Process" || a.Kind == "CmdHistory") && b.stage == pathPersistence:
		values := []string{b.file, b.command}
		if b.Kind == "Account" {
			values = []string{b.user}
			if !pathAccountCommand(a, windows) {
				break
			}
		} else if pathNormalize(b.Label, windows) != pathNormalize(b.user, windows) {
			values = append(values, b.Label)
		}
		for _, value := range values {
			if pathToken(a.command, value, windows) || pathToken(a.file, value, windows) {
				return "command-persistence", "执行命令引用持久化对象：" + value
			}
		}
	case a.Kind == "Process" && b.Kind == "Connection":
		if a.pid > 0 && a.pid == b.pid {
			return "process-connection", fmt.Sprintf("连接与进程的 PID 相同：%d", a.pid)
		}
	case (a.Kind == "FileTimeline" || a.Kind == "RuleHit") && b.Kind == "Persistence":
		if a.file != "" && (pathNormalize(a.file, windows) == pathNormalize(b.file, windows) ||
			pathToken(b.command, a.file, windows)) {
			return "file-persistence", "持久化位置或命令引用同一文件：" + a.file
		}
	}
	return "", ""
}

func pathAccountCommand(a pathFinding, windows bool) bool {
	for _, verb := range []string{"useradd", "adduser", "New-LocalUser", "net user", "net.exe user"} {
		if pathToken(a.command, verb, windows) || pathToken(a.file, verb, windows) {
			if !strings.Contains(verb, " user") || pathToken(a.command, "add", windows) {
				return true
			}
		}
	}
	return false
}

func pathWebRuntime(f pathFinding) bool {
	name := strings.ToLower(f.name)
	switch name {
	case "apache", "apache2", "httpd", "nginx", "caddy", "lighttpd", "tomcat", "uwsgi", "gunicorn", "uvicorn", "php-cgi":
		return true
	}
	if name == "php-fpm" || strings.HasPrefix(name, "php-fpm") && len(name) > len("php-fpm") &&
		name[len("php-fpm")] >= '0' && name[len("php-fpm")] <= '9' {
		return true
	}
	for _, marker := range []string{"org.apache.catalina.startup.Bootstrap", "http.server", "gunicorn", "uvicorn", "uwsgi", "rackup"} {
		if pathToken(f.command, marker, false) {
			return true
		}
	}
	return strings.HasPrefix(name, "php") && pathToken(f.command, "-S", false)
}

func pathWebChild(a, b pathFinding, fs []pathFinding, procs map[int32]int) (string, string) {
	switch a.Kind {
	case "Webshell", "FileTimeline", "RuleHit":
	default:
		return "", ""
	}
	if !path.IsAbs(a.file) || !path.IsAbs(b.cwd) || b.Unix <= 0 || pathWebRuntime(b) ||
		(a.Unix > 0 && (b.Unix < a.Unix || b.Unix-a.Unix > pathWindow)) {
		return "", ""
	}
	dir, cwd := path.Dir(a.file), path.Clean(b.cwd)
	if dir == "/" || cwd != dir && !strings.HasPrefix(cwd, dir+"/") {
		return "", ""
	}
	if b.ppid == 1 && cwd == dir && a.Unix > 0 && a.user != "" && a.user == b.user && a.user != "root" {
		for _, runtime := range fs {
			if runtime.Kind == "Process" && runtime.user == b.user && pathWebRuntime(runtime) {
				return "web-cwd-process", fmt.Sprintf("PPID=1，原始谱系不可用；工作目录 %s、Web 服务账号 %s 与文件属主相同，进程晚于文件 %d 秒。", cwd, b.user, b.Unix-a.Unix)
			}
		}
	}
	seen := map[int32]bool{b.pid: true}
	for ppid := b.ppid; ppid > 1 && !seen[ppid]; {
		p, ok := procs[ppid]
		if !ok || fs[p].Unix > b.Unix {
			break
		}
		seen[ppid] = true
		parent := fs[p]
		if pathWebRuntime(parent) {
			return "web-child-process", fmt.Sprintf("进程谱系包含 Web 服务 %s (PID %d)，工作目录 %s 位于载荷目录 %s；不能据此判定由该文件启动。", parent.name, parent.pid, cwd, dir)
		}
		ppid = parent.ppid
	}
	return "", ""
}

func pathCommandFields(command string) []string {
	var fields []string
	var field strings.Builder
	var quote rune
	for _, r := range command {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				field.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
		case unicode.IsSpace(r) || strings.ContainsRune(";=|&()", r):
			if field.Len() != 0 {
				fields = append(fields, field.String())
				field.Reset()
			}
		default:
			field.WriteRune(r)
		}
	}
	if quote == 0 && field.Len() != 0 {
		fields = append(fields, field.String())
	}
	return fields
}

func pathPersistenceProcess(a, b pathFinding) string {
	if strings.HasPrefix(b.command, "Environment") {
		return ""
	}
	fields := pathCommandFields(a.command)
	if a.file != "" {
		fields = append(fields, a.file)
	}
	targets := pathCommandFields(b.command)
	for i, n := 0, len(targets); i+2 < n; i++ {
		switch path.Base(targets[i]) {
		case "sh", "bash", "dash", "ash", "ksh", "zsh":
			switch targets[i+1] {
			case "-c", "-lc", "-cl":
				targets = append(targets, pathCommandFields(targets[i+2])...)
			}
		}
	}
	for _, field := range fields {
		if !path.IsAbs(field) {
			continue
		}
		file := path.Clean(field)
		base := strings.TrimRight(strings.ToLower(path.Base(file)), "0123456789.")
		switch base {
		case "sh", "bash", "dash", "zsh", "ash", "ksh", "fish", "busybox", "python", "perl", "ruby", "node", "nodejs", "php", "php-cgi", "java", "lua", "env", "sudo", "su", "nohup", "timeout":
			continue
		}
		for _, target := range targets {
			if path.IsAbs(target) && path.Clean(target) == file {
				return file
			}
		}
	}
	return ""
}

func linkPathFindings(g *model.IntrusionPathGraph, fs []pathFinding, conns []model.Connection, windows bool) ([][]int, []int, [len(pathStages)]int) {
	byStage := make([][]int, len(pathStages))
	groups := make([]int, len(fs))
	procs := map[int32]int{}
	remote := map[int32][]string{}
	for i, f := range fs {
		groups[i] = i
		byStage[f.stage] = append(byStage[f.stage], i)
		if f.Kind == "Process" && f.pid > 0 {
			procs[f.pid] = i
		}
	}
	for _, c := range conns {
		if c.PID > 0 && shared.CorrelationIP(c.RemoteAddr).IsValid() {
			remote[c.PID] = append(remote[c.PID], c.RemoteAddr)
		}
	}
	in, out := make([][]int, len(fs)), make([][]int, len(fs))
	parent := make(map[int]int)
	type crossStageLink struct{ from, to, edge int }
	var crossLinks []crossStageLink
	directFromEarlier := make([]bool, len(fs))
	root := func(i int) int {
		for groups[i] != i {
			groups[i] = groups[groups[i]]
			i = groups[i]
		}
		return i
	}
	add := func(i, j int, relation, label, confidence, reason string, ev []model.PathEvidence, context bool) {
		k := len(g.Edges)
		g.Edges = append(g.Edges, model.PathEdge{From: fs[i].ID, To: fs[j].ID, Relation: relation,
			Label: label, Confidence: confidence, Reason: reason, Evidence: ev, Context: context})
		if !context {
			in[j], out[i] = append(in[j], k), append(out[i], k)
		}
	}
	eligible := func(f pathFinding) bool { return pathRisk(f.RiskLevel) && (f.Kind != "Process" || f.pid != 1) }
	commitDirect := func(i, j int, relation, reason string) {
		a, b := fs[i], fs[j]
		ev := []model.PathEvidence{a.Evidence[0], b.Evidence[0]}
		if relation == "event-ip" {
			ev = append(ev, model.PathEvidence{Source: model.DimNetwork, Detail: fmt.Sprintf("PID=%d；%s", b.pid, reason)})
		}
		if a.stage == b.stage {
			label := "进程谱系"
			if a.stage == pathEntry {
				label = "账号关联"
			}
			add(i, j, relation, label, model.PathEvidenced, reason, ev, true)
			return
		}
		crossLinks = append(crossLinks, crossStageLink{i, j, len(g.Edges)})
		add(i, j, relation, "待核实关联", model.PathEvidenced, reason, ev, true)
		groups[root(j)] = root(i)
	}
	var history []windowsPathCandidate
	direct := func(i, j int) bool {
		a, b := fs[i], fs[j]
		relation, reason := directPathLink(a, b, remote[b.pid], windows)
		if relation == "" {
			return false
		}
		if a.win != nil || b.win != nil {
			history = append(history, windowsPathCandidate{i, j, relation, reason})
		} else {
			commitDirect(i, j, relation, reason)
		}
		return true
	}
	for i, f := range fs {
		if f.Kind == "Process" && f.pid != 1 && f.ppid > 1 && pathRisk(f.RiskLevel) {
			if j, ok := procs[f.ppid]; ok && j != i {
				cycle := false
				for p := j; ; {
					if p == i {
						cycle = true
						break
					}
					next, found := parent[p]
					if !found {
						break
					}
					p = next
				}
				if !cycle && direct(j, i) {
					parent[i] = j
				}
			}
		}
		if !eligible(f) && f.win == nil {
			continue
		}
		for _, stage := range pathDirectTargets(f) {
			for _, j := range byStage[stage] {
				if eligible(fs[j]) || fs[j].win != nil || windows &&
					(f.Kind == "FileTimeline" && fs[j].winTask ||
						(f.Kind == "WindowsProcess" || f.Kind == "WindowsScriptBlock") && fs[j].Kind == "Persistence") {
					direct(i, j)
				}
			}
		}
	}
	if windows {
		linkWindowsPathContext(fs, direct)
		history = appendWindowsIISLinks(history, fs, byStage)
	}
	omitted := selectWindowsPathLinks(fs, history, root, commitDirect)
	anchored := make([]bool, len(fs))
	for i, f := range fs {
		groups[i] = root(i)
		if f.RiskLevel == model.RiskHigh {
			anchored[groups[i]] = true
		}
	}
	for _, link := range crossLinks {
		if !anchored[groups[link.from]] {
			continue
		}
		e := &g.Edges[link.edge]
		e.Context, e.Label = false, "有证据"
		in[link.to] = append(in[link.to], link.edge)
		out[link.from] = append(out[link.from], link.edge)
		directFromEarlier[link.to] = true
	}
	for stage := 1; stage < len(byStage); stage++ {
		var prev []int
		for _, i := range byStage[stage-1] {
			if fs[i].win == nil && eligible(fs[i]) && fs[i].Unix > 0 {
				prev = append(prev, i)
			}
		}
		sort.SliceStable(prev, func(i, j int) bool { return fs[prev[i]].Unix < fs[prev[j]].Unix })
		byGroup := make(map[int][]int)
		for _, i := range prev {
			if group := groups[i]; anchored[group] {
				byGroup[group] = append(byGroup[group], i)
			}
		}
		for _, j := range byStage[stage] {
			f := fs[j]
			if f.win != nil || !eligible(f) || f.Unix <= 0 || directFromEarlier[j] || f.Kind == "Persistence" {
				continue
			}
			nearest := func(candidates []int) int {
				pos := sort.Search(len(candidates), func(k int) bool { return fs[candidates[k]].Unix > f.Unix })
				if pos == 0 || f.Unix-fs[candidates[pos-1]].Unix > pathWindow {
					return -1
				}
				return candidates[pos-1]
			}
			i := nearest(byGroup[groups[j]])
			context := i < 0
			if context {
				i = nearest(prev)
			}
			if i >= 0 {
				add(i, j, "time-window", "推测", model.PathInferred,
					fmt.Sprintf("相邻阶段相差 %d 秒（30 分钟时间窗推测）；没有直接证据。", f.Unix-fs[i].Unix), []model.PathEvidence{}, context)
			}
		}
	}
	extend := func(i, j int, relation, reason, confidence string) {
		from, to := root(i), root(j)
		if confidence == model.PathInferred && anchored[to] && from != to {
			return
		}
		groups[to] = from
		label := "有证据"
		if confidence == model.PathInferred {
			label = "推测"
		}
		add(i, j, relation, label, confidence, reason, []model.PathEvidence{fs[i].Evidence[0], fs[j].Evidence[0]}, false)
	}
	connected := func(i int) bool { return anchored[root(i)] }
	hasLink := func(i, j int) bool {
		for _, k := range out[i] {
			if g.Edges[k].To == fs[j].ID {
				return true
			}
		}
		return false
	}
	for _, i := range byStage[pathPayload] {
		if !connected(i) {
			continue
		}
		a := fs[i]
		for _, j := range byStage[pathExecution] {
			b := fs[j]
			if b.Kind != "Process" || b.pid <= 1 || hasLink(i, j) {
				continue
			}
			relation, reason := directPathLink(a, b, nil, windows)
			confidence := model.PathEvidenced
			if relation == "" && !windows {
				relation, reason = pathWebChild(a, b, fs, procs)
				if relation == "web-cwd-process" {
					confidence = model.PathInferred
				}
			}
			if relation != "" {
				extend(i, j, relation, reason, confidence)
			}
		}
	}
	nearest := make(map[int]int)
	for _, i := range byStage[pathExecution] {
		a := fs[i]
		if a.Kind != "Process" || a.pid <= 1 || !connected(i) {
			continue
		}
		for _, j := range byStage[pathPersistence] {
			b := fs[j]
			if b.Kind != "Persistence" || hasLink(i, j) {
				continue
			}
			relation, reason := directPathLink(a, b, nil, windows)
			if relation == "" && !windows {
				if file := pathPersistenceProcess(a, b); file != "" {
					relation, reason = "persistence-process", "持久化命令与进程引用同一可执行文件或脚本："+file+"；不能据此确定文件作者。"
				}
			}
			if relation != "" {
				extend(i, j, relation, reason, model.PathEvidenced)
				continue
			}
			if !windows && a.Unix > 0 && b.Unix >= a.Unix && b.Unix-a.Unix <= pathWindow && a.user != "" && a.user != "root" && a.user == b.user {
				if prior, ok := nearest[j]; !ok || a.Unix > fs[prior].Unix {
					nearest[j] = i
				}
			}
		}
		for _, j := range byStage[pathImpact] {
			if fs[j].win != nil || hasLink(i, j) {
				continue
			}
			if relation, reason := directPathLink(a, fs[j], nil, windows); relation != "" {
				extend(i, j, relation, reason, model.PathEvidenced)
			}
		}
	}
	for _, j := range byStage[pathPersistence] {
		if i, ok := nearest[j]; ok && len(in[j]) == 0 {
			extend(i, j, "time-window", fmt.Sprintf("同一账号 %s；持久化文件 mtime 晚于进程启动 %d 秒；不能据此确定文件作者。",
				fs[i].user, fs[j].Unix-fs[i].Unix), model.PathInferred)
		}
	}
	for i := range groups {
		groups[i] = root(i)
	}
	return extractPathChains(g, in, out), groups, omitted
}

func pathDirectTargets(f pathFinding) []int {
	switch f.Kind {
	case "WebLog":
		return []int{pathPayload}
	case "EventLog":
		return []int{pathExecution, pathPersistence}
	case "WindowsLogon", "WindowsAccount":
		return []int{pathExecution}
	case "FileTimeline", "RuleHit":
		return []int{pathExecution, pathPersistence}
	case "Webshell", "MemShell":
		return []int{pathExecution}
	case "Process":
		return []int{pathPersistence, pathImpact}
	case "WindowsProcess", "WindowsScriptBlock":
		return []int{pathPersistence}
	case "CmdHistory":
		return []int{pathPersistence}
	}
	return nil
}

// Keep one best route to each sink instead of enumerating an exponential
// number of overlapping routes. The graph retains every evidence link.
func extractPathChains(g *model.IntrusionPathGraph, in, out [][]int) [][]int {
	type route struct{ previous, evidence, length int }
	routes := make([]route, len(in))
	degree, index := make([]int, len(in)), make(map[string]int, len(in))
	queue := make([]int, 0, len(in))
	for i := range in {
		index[g.Nodes[i].ID] = i
		degree[i] = len(in[i])
		routes[i].previous = -1
		if degree[i] == 0 {
			queue = append(queue, i)
		}
	}
	for head := 0; head < len(queue); head++ {
		i := queue[head]
		for _, k := range out[i] {
			edge := g.Edges[k]
			j := index[edge.To]
			candidate := route{i, routes[i].evidence, routes[i].length + 1}
			if edge.Confidence == model.PathEvidenced {
				candidate.evidence++
			}
			if candidate.evidence > routes[j].evidence ||
				(candidate.evidence == routes[j].evidence && candidate.length > routes[j].length) {
				routes[j] = candidate
			}
			degree[j]--
			if degree[j] == 0 {
				queue = append(queue, j)
			}
		}
	}
	var chains [][]int
	for i := range out {
		if len(out[i]) != 0 || routes[i].evidence == 0 {
			continue
		}
		var chain []int
		for j := i; j >= 0; j = routes[j].previous {
			chain = append(chain, j)
		}
		slices.Reverse(chain)
		chains = append(chains, chain)
	}
	return chains
}

func pathSourceStages(dim, part string) []int {
	switch dim {
	case model.DimLogAudit, model.DimWebLog:
		return []int{pathEntry}
	case model.DimFileTimeline, model.DimRules, model.DimMemShell:
		return []int{pathPayload}
	case model.DimProcess, model.DimCmdHistory, model.DimExecArtifacts:
		return []int{pathExecution}
	case model.DimPersistence:
		if strings.Contains(strings.ToLower(part), "webshell") {
			return []int{pathPayload}
		}
		if part == "" {
			return []int{pathPayload, pathPersistence}
		}
		return []int{pathPersistence}
	case model.DimAccounts:
		return []int{pathPersistence}
	case model.DimNetwork, model.DimNetRecon:
		return []int{pathImpact}
	}
	return nil
}

func pathGaps(r *model.ScanResult, fs []pathFinding, chains [][]int) []model.PathGap {
	issues := make([]map[string]string, len(pathStages))
	known := make(map[string]bool)
	windows := corrWindows(r)
	record := func(dim, part, source, reason string) {
		known[dim] = true
		if source == "" {
			source = part
		}
		if source == "" {
			source = dim
		}
		stages := pathSourceStages(dim, part)
		if dim == model.DimLogAudit && windows {
			switch strings.ToLower(source) {
			case "security":
				stages = []int{pathEntry, pathExecution, pathPersistence}
			case "system":
				stages = []int{pathPersistence}
			case "microsoft-windows-powershell/operational":
				stages = []int{pathExecution}
			case "microsoft-windows-taskscheduler/operational":
				stages = []int{pathExecution, pathPersistence}
			case "microsoft-windows-sysmon/operational":
				stages = []int{pathExecution, pathPersistence, pathImpact}
			default:
				if part == "" || strings.Contains(part, "Windows") {
					stages = []int{pathEntry, pathExecution, pathPersistence, pathImpact}
				}
			}
		}
		for _, s := range stages {
			if issues[s] == nil {
				issues[s] = make(map[string]string)
			}
			issues[s][source] = reason
		}
	}
	for _, s := range r.Sources {
		if s.Incomplete() || windows && s.Dimension == model.DimLogAudit && s.Status == model.SourceNotFound &&
			(strings.EqualFold(s.Source, "Microsoft-Windows-Sysmon/Operational") ||
				strings.EqualFold(s.Source, "Microsoft-Windows-PowerShell/Operational")) {
			record(s.Dimension, s.Part, s.Source, string(s.Status)+" "+s.Detail)
		}
	}
	if windows {
		for _, e := range r.EventLogs {
			if _, known := issues[pathExecution]["Microsoft-Windows-PowerShell/Operational"]; !known &&
				e.EventID == 4104 && e.Channel == "PowerShell/Operational" && e.Category == "脚本块日志未开启" {
				record(model.DimLogAudit, "", "Microsoft-Windows-PowerShell/Operational", e.Detail)
			}
		}
	}
	for _, t := range r.Timeouts {
		record(t.Dimension, t.Part, "", model.CoverageTimeout)
	}
	for _, u := range r.Unsupported {
		record(u.Dimension, u.Part, "", model.CoverageUnsupported+" "+u.Reason)
	}
	for _, c := range r.Coverage {
		if c.Status == model.CoverageSkipped || c.Status == model.CoverageUnsupported ||
			(!known[c.Dimension] && (c.Status == model.CoverageTimeout || c.SourceIssues > 0)) {
			record(c.Dimension, "", "", c.Status+" "+c.Note)
		}
	}
	gaps := []model.PathGap{}
	for stage, s := range pathStages {
		sources := make([]string, 0, len(issues[stage]))
		for source := range issues[stage] {
			sources = append(sources, source)
		}
		sort.Strings(sources)
		var reasons []string
		for _, source := range sources {
			reasons = append(reasons, source+"："+strings.TrimSpace(issues[stage][source]))
		}
		locations := make(map[string]bool)
		for _, chain := range chains {
			before, after, present := "链起点", "链终点", false
			for _, i := range chain {
				switch {
				case fs[i].stage < stage:
					before = fs[i].StageLabel
				case fs[i].stage == stage:
					present = true
				case fs[i].stage > stage:
					after = fs[i].StageLabel
				}
				if present || fs[i].stage > stage {
					break
				}
			}
			if !present {
				locations[before+" → "+after] = true
			}
		}
		if len(locations) == 0 && len(sources) > 0 {
			locations[s.label+"（采集覆盖）"] = true
		}
		where := make([]string, 0, len(locations))
		for label := range locations {
			where = append(where, label)
		}
		sort.Strings(where)
		for _, label := range where {
			reason := "没有足以连接此阶段的观测记录；不代表该活动未发生。"
			if len(reasons) > 0 {
				reason = strings.Join(reasons, "；")
			}
			gaps = append(gaps, model.PathGap{Stage: s.id, StageLabel: s.label, Between: label, Reason: reason,
				MissingSources: sources, Impact: "无法完整核实此阶段与前后活动的关系。"})
		}
	}
	return gaps
}
