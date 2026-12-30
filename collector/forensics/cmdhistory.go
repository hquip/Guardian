package forensics

import (
	"bufio"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	cmdHistMaxLinesPerFile = 20000 // 单历史文件解析行数上限
	cmdHistMaxItems        = 300   // 上报条数上限
	trafficHistoryMaxItems = 60
)

// 各类可疑命令特征（小写匹配）。
var (
	histDownloadExec = []string{
		"wget ", "curl ", "tftp ", "certutil -urlcache", "certutil  -urlcache",
		"bitsadmin", "invoke-webrequest", "iwr ", "downloadstring", "downloadfile",
		"start-bitstransfer",
	}
	histRevShell = []string{
		"/dev/tcp/", "/dev/udp/", "bash -i", "sh -i", "nc -e", "ncat -e", "mkfifo",
		"socat ", "-nop -c", "exec 5<>",
	}
	// histInterpOneLiner 解释器一行命令（python -c 等）极常见于正常开发/运维，
	// 单独出现绝不算反弹 shell；仅当同条命令还含联网/起 shell 信号(下方)时才判定。
	histInterpOneLiner = []string{
		"python -c", "python3 -c", "python2 -c", "perl -e", "ruby -e",
		"php -r", "node -e", "node -p", "lua -e",
	}
	// 反弹 shell = 「联网原语」与「起 shell / 复制 fd 原语」同时出现；二者缺一即视为普通脚本。
	// 这样能排除 sqlite3.connect('x.db')(数据库连接)、JS 正则 .exec() 等良性用法的误报。
	histNetPrim = []string{
		"socket.socket", "socket(", "connect((", "/dev/tcp", "/dev/udp",
		"fsockopen", "create_connection", "af_inet",
	}
	histShellPrim = []string{
		"pty.spawn", "os.dup2", "dup2(", "/bin/sh", "/bin/bash", "/bin/zsh",
		"sh -i", "cmd.exe", "shell_exec", "subprocess",
	}
	histPrivEsc = []string{
		"chmod +s", "chmod u+s", "chmod 4777", "chmod 6777", "useradd", "adduser",
		"usermod -ag", "usermod -g", ">> /etc/passwd", ">>/etc/passwd", "authorized_keys",
		"chattr +i", "setcap ", "/etc/sudoers", "passwd root", "net user /add", "net localgroup administrators",
	}
	histClearTrace = []string{
		"history -c", "unset histfile", "histsize=0", "rm -rf /var/log", "rm -f /var/log",
		"> /var/log", ".bash_history", "wevtutil cl", "clear-eventlog", "shred ", "truncate -s 0",
	}
	histLateral = []string{
		"sshpass", "hydra ", "proxychains", "psexec", "frpc", "frps", "nps ",
		" net user", "net group", "wmic ", "evil-winrm", "crackmapexec", "nmap ", "masscan",
	}
	histObfuscate = []string{
		"base64 -d", "base64 --decode", "frombase64string", "-enc ", "-encodedcommand",
		"|base64", "eval(", "xxd -r",
	}
)

// cmdHistoryPaths 返回当前平台需要解析的命令历史文件（含通配，自动展开 + 去重）。
func cmdHistoryPaths() []string {
	var pats []string
	if runtime.GOOS == "windows" {
		pats = []string{
			`C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`,
		}
	} else {
		pats = []string{
			"/root/.bash_history", "/root/.zsh_history", "/root/.sh_history", "/root/.ash_history",
			"/home/*/.bash_history", "/home/*/.zsh_history", "/home/*/.sh_history", "/home/*/.ash_history",
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, p := range pats {
		if strings.ContainsAny(p, "*?[") {
			matches, _ := filepath.Glob(p)
			for _, m := range matches {
				if !seen[m] {
					seen[m] = true
					out = append(out, m)
				}
			}
		} else if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// histMeta 从历史文件路径推断所属用户与 shell 类型。
func histMeta(path string) (user, shell string) {
	base := strings.ToLower(filepath.Base(path))
	switch {
	case strings.Contains(base, "consolehost_history"):
		shell = "powershell"
	case strings.Contains(base, "zsh"):
		shell = "zsh"
	default:
		shell = "bash"
	}
	if runtime.GOOS == "windows" {
		parts := strings.Split(path, string(os.PathSeparator))
		for i, p := range parts {
			if strings.EqualFold(p, "Users") && i+1 < len(parts) {
				user = parts[i+1]
				break
			}
		}
	} else if strings.HasPrefix(path, "/root/") {
		user = "root"
	} else if strings.HasPrefix(path, "/home/") {
		rest := strings.TrimPrefix(path, "/home/")
		if i := strings.IndexByte(rest, '/'); i > 0 {
			user = rest[:i]
		}
	}
	return user, shell
}

// scoreHistoryCmd 对单条命令按可疑模式评分，返回分数与命中原因。
func scoreHistoryCmd(cmd string) (int, []string, bool) {
	l := strings.ToLower(cmd)
	var sc int
	var rs []string
	hit := func(pats []string, score int, label string) {
		if h, ok := shared.MatchAny(l, pats); ok {
			sc += score
			rs = append(rs, label+": "+strings.TrimSpace(h))
		}
	}
	hit(histRevShell, 60, "反弹 shell")
	// 解释器一行命令：仅在「联网原语」与「起 shell 原语」同时出现时才算反弹 shell，否则视为正常开发命令不计分。
	if interp, ok := shared.MatchAny(l, histInterpOneLiner); ok {
		net, hasNet := shared.MatchAny(l, histNetPrim)
		sh, hasShell := shared.MatchAny(l, histShellPrim)
		if hasNet && hasShell {
			sc += 60
			rs = append(rs, "反弹 shell（解释器 "+strings.TrimSpace(interp)+"：联网 "+strings.TrimSpace(net)+" + 起 shell "+strings.TrimSpace(sh)+"）")
		}
	}
	hit(histClearTrace, 50, "清除痕迹")
	hit(histDownloadExec, 35, "下载工具")
	hit(histPrivEsc, 40, "提权/后门")
	hit(histLateral, 30, "内网横向/扫描")
	hit(histObfuscate, 25, "编码混淆")
	if metadata := shared.CloudMetadataIndicator(l, true); metadata != "" {
		sc += 65
		rs = append(rs, "访问云元数据端点（T1552.005）: "+metadata)
	}
	if strings.Contains(l, "|bash") || strings.Contains(l, "| bash") ||
		strings.Contains(l, "|sh") || strings.Contains(l, "| sh") {
		sc += 30
		rs = append(rs, "管道直接执行（下载即运行）")
	}
	trafficOnly := false
	if traffic := shared.TrafficCommandReasons(cmd); len(traffic) > 0 {
		trafficOnly = sc == 0 || len(rs) == 1 && strings.HasPrefix(rs[0], "下载工具: ")
		if sc == 0 {
			sc = 15
		}
		rs = append(rs, traffic...)
	}
	return sc, rs, trafficOnly
}

// CollectCmdHistory 解析全用户命令历史，上报命中可疑模式的命令（按风险分降序）。
func CollectCmdHistory() []model.CmdHistoryItem {
	return CollectCmdHistoryFrom(cmdHistoryPaths())
}

func CollectCmdHistoryFrom(paths []string) []model.CmdHistoryItem {
	src := shared.SourceFor(model.DimCmdHistory, "命令历史")
	var out []model.CmdHistoryItem
	var traffic []model.CmdHistoryItem
	trafficLimited := false
	seen := map[string]bool{}
	readFiles := 0
	hitItemLimit := false

collect:
	for _, fp := range paths {
		f, err := os.Open(fp)
		if err != nil {
			if !src.RecordFileErr(fp, err, "") {
				src.Record(fp, model.SourceUnavailable, 0, "无法读取命令历史")
			}
			continue
		}
		readFiles++
		user, shell := histMeta(fp)
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		lines := 0
		hitLineLimit := false
		lastTS := "" // bash HISTTIMEFORMAT 的 #epoch 行作用于下一条命令
		for sc.Scan() {
			lines++
			if lines > cmdHistMaxLinesPerFile {
				hitLineLimit = true
				break
			}
			line, ts := historyLine(sc.Text(), &lastTS)
			if line == "" {
				continue
			}
			score, reasons, trafficOnly := scoreHistoryCmd(line)
			if score <= 0 {
				continue
			}
			key := user + "|" + line
			if seen[key] {
				continue
			}
			seen[key] = true
			item := historyItem(line, ts, fp, user, shell, score, reasons)
			if trafficOnly {
				if len(traffic) < trafficHistoryMaxItems {
					traffic = append(traffic, item)
				} else {
					trafficLimited = true
				}
				continue
			}
			out = append(out, item)
			if len(out) >= cmdHistMaxItems {
				hitItemLimit = true
				f.Close()
				src.HitLimit(fp, lines, "命令历史上报总条数达到上限 "+shared.Itoa(cmdHistMaxItems)+"，提前中止后续解析")
				break collect
			}
		}
		f.Close()
		if hitLineLimit {
			src.HitLimit(fp, cmdHistMaxLinesPerFile, "单文件解析达到上限 "+shared.Itoa(cmdHistMaxLinesPerFile)+" 行")
		} else if err := sc.Err(); err != nil {
			if !src.RecordFileErr(fp, err, "") {
				src.HitLimit(fp, lines, "命令历史读取中断")
			}
		} else {
			src.Read(fp, lines, "")
		}
	}
	if readFiles == 0 && !hitItemLimit {
		src.NotFound("用户命令历史文件", "常见 bash/zsh/PowerShell 历史文件在本机均未找到")
	}
	if trafficLimited {
		src.HitLimit("数据归集、传输或洪泛命令", trafficHistoryMaxItems, "流量取证命令达到独立上报上限")
	}
	out = append(out, traffic...)

	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].RiskScore > out[j-1].RiskScore; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// epochToStr 把 Unix 秒字符串转为可读时间；非法/为 0 返回空串。
func epochToStr(s string) string {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return ""
	}
	return time.Unix(n, 0).Format("2006-01-02 15:04:05")
}

func historyLine(line string, lastTS *string) (string, string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", ""
	}
	ts := ""
	if len(line) > 1 && line[0] == '#' && shared.IsAllDigitsStr(line[1:]) { // bash: "#1718000000"
		*lastTS = epochToStr(line[1:])
		return "", ""
	}
	if strings.HasPrefix(line, ": ") { // zsh 扩展历史: ": 1609459200:0;cmd"
		if i := strings.IndexByte(line, ';'); i > 0 {
			meta := line[2:i]
			if c := strings.IndexByte(meta, ':'); c > 0 {
				ts = epochToStr(strings.TrimSpace(meta[:c]))
			}
			line = line[i+1:]
		}
	}
	if ts == "" {
		ts = *lastTS
	}
	*lastTS = ""
	return line, ts
}

func historyItem(line, ts, fp, user, shell string, score int, reasons []string) model.CmdHistoryItem {
	command := shared.RedactCloudMetadataCommand(line)
	item := model.CmdHistoryItem{
		User:        user,
		Shell:       shell,
		Command:     command,
		Source:      fp,
		Time:        ts,
		RiskLevel:   shared.LevelFromScore(score),
		RiskScore:   score,
		RiskReasons: reasons,
	}
	if command != line {
		item.SetHiddenCommandMatcher(shared.HiddenCommandMatcher(line))
	}
	return item
}

// AnalyzeHistoryLines applies the command-history rules without opening host files.
func AnalyzeHistoryLines(lines []string, source, user, shell string, cutoff time.Time) []model.CmdHistoryItem {
	var out []model.CmdHistoryItem
	var lastTS string
	seen := make(map[string]bool)
	for _, raw := range lines {
		line, ts := historyLine(raw, &lastTS)
		if line == "" || seen[line] {
			continue
		}
		if t, err := time.ParseInLocation("2006-01-02 15:04:05", ts, time.Local); err == nil && t.Before(cutoff) {
			continue
		}
		score, reasons, _ := scoreHistoryCmd(line)
		if score > 0 {
			seen[line] = true
			out = append(out, historyItem(line, ts, source, user, shell, score, reasons))
		}
	}
	return out
}
