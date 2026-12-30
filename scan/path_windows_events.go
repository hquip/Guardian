package scan

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"guardian/model"
)

func addWindowsPathFindings(events []model.EventLogItem, add func(pathFinding, string, string, string, int64, model.RiskLevel, string, string, []string)) {
	for i := range events {
		e := &events[i]
		w := e.WindowsEvidence
		if w == nil || e.Time == "" {
			continue
		}
		f := pathFinding{win: w, event: e}
		var kind, label, detail string
		switch e.EventID {
		case 4688, 1:
			if w.Image == "" || w.PID <= 0 {
				continue
			}
			f.stage, kind = pathExecution, "WindowsProcess"
			f.file, f.command = w.Image, w.Command
			label = fmt.Sprintf("%s (PID %d)", path.Base(pathNormalize(w.Image, true)), w.PID)
			detail = fmt.Sprintf("PID=%d PPID=%d；%s", w.PID, w.ParentPID, w.Image)
			if account := windowsPathAccount(w); account != "" {
				detail += "；账号：" + account
			}
		case 4104:
			f.stage, kind = pathExecution, "WindowsScriptBlock"
			f.file, f.command = w.ScriptPath, w.Script
			label, detail = e.Category, w.ScriptPath
		case 7045, 4698, 4702, 13:
			if w.Object == "" {
				continue
			}
			f.stage, kind = pathPersistence, "WindowsPersistence"
			f.command = w.Command
			label, detail = w.Object, e.Category+"；"+w.Object
		case 3:
			if w.PID <= 0 || w.Image == "" || w.Endpoint == "" || w.Port == 0 {
				continue
			}
			f.stage, kind = pathImpact, "WindowsConnection"
			label = fmt.Sprintf("%s port %d", w.Endpoint, w.Port)
			detail = fmt.Sprintf("PID=%d；%s → %s", w.PID, w.Image, label)
		case 4624, 4625, 4720, 4732:
			if w.User == "" && w.SID == "" {
				continue
			}
			f.stage, kind = pathEntry, "WindowsLogon"
			if e.EventID == 4720 || e.EventID == 4732 {
				kind = "WindowsAccount"
			}
			account := windowsPathAccount(w)
			label = e.Category + "：" + firstPathValue(account, w.SID)
			detail = label
		default:
			continue
		}
		add(f, kind, label, e.Time, 0, e.RiskLevel, fmt.Sprintf("%s/%d", e.Channel, e.EventID), detail, e.RiskReasons)
	}
}

func windowsPathAccount(w *model.WindowsEventEvidence) string {
	if w.User != "" && w.Domain != "" && !strings.Contains(w.User, `\`) {
		return w.Domain + `\` + w.User
	}
	return w.User
}

func windowsSameAccount(a, b *model.WindowsEventEvidence) bool {
	validSID := func(s string) bool { return s != "" && s != "S-1-0-0" }
	if validSID(a.SID) && validSID(b.SID) {
		return strings.EqualFold(a.SID, b.SID)
	}
	account := windowsPathAccount(a)
	return account != "" && strings.EqualFold(account, windowsPathAccount(b))
}

func windowsPathOrdered(a, b pathFinding) bool {
	return a.Unix > 0 && b.Unix >= a.Unix && b.Unix-a.Unix <= pathWindow
}

func windowsPathLink(a, b pathFinding) (string, string) {
	switch {
	case b.Kind == "WindowsProcess" || b.Kind == "WindowsScriptBlock":
		if a.stage == pathPayload {
			file := pathNormalize(a.file, true)
			if windowsAbsoluteFile(file) && (windowsFilePath(pathNormalize(b.file, true)) == windowsFilePath(file) || pathToken(b.command, file, true) ||
				slices.ContainsFunc(pathCommandFields(pathNormalize(b.command, true)), func(arg string) bool {
					return windowsAbsoluteFile(arg) && windowsFilePath(arg) == windowsFilePath(file)
				})) {
				return "payload-windows-execution", "历史执行记录引用载荷：" + a.file
			}
		}
		if b.Kind != "WindowsProcess" || a.win == nil {
			break
		}
		if (a.Kind == "WindowsAccount" || a.Kind == "WindowsLogon" && a.event.EventID == 4624) &&
			windowsPathOrdered(a, b) && windowsSameAccount(a.win, b.win) {
			return "windows-event-account", "历史记录与进程账号匹配"
		}
		if a.Kind == "WindowsProcess" && windowsPathOrdered(a, b) &&
			a.win.PID == b.win.ParentPID && a.win.PID != b.win.PID &&
			windowsSameGUID(a.win.ProcessGUID, b.win.ParentGUID) {
			return "parent-process", fmt.Sprintf("历史父进程 PID = 子进程 PPID = %d", a.win.PID)
		}
	case b.Kind == "WindowsConnection" && a.Kind == "WindowsProcess":
		if windowsPathOrdered(a, b) && a.win.PID == b.win.PID &&
			windowsSameGUID(a.win.ProcessGUID, b.win.ProcessGUID) &&
			windowsImage(a.win.Image) == windowsImage(b.win.Image) {
			return "windows-process-connection", fmt.Sprintf("历史连接与进程的 PID 和映像路径相同（PID=%d）", a.win.PID)
		}
	case (b.Kind == "WindowsPersistence" || b.Kind == "Persistence") &&
		(a.Kind == "WindowsProcess" || a.Kind == "WindowsScriptBlock" || a.Kind == "Process"):
		if file := windowsPersistenceReference(a, b); file != "" {
			return "windows-execution-persistence", "历史执行与持久化配置引用同一路径：" + file
		}
	case a.win != nil && b.win != nil && a.stage == pathEntry && b.stage == pathEntry:
		if windowsPathOrdered(a, b) && windowsSameAccount(a.win, b.win) {
			switch {
			case a.event.EventID == 4625 && b.event.EventID == 4624:
				return "windows-logon-pair", "同一账号在失败后成功登录"
			case a.event.EventID == 4720 && b.event.EventID == 4732:
				return "windows-account-group", "新建账号与加入本地组的成员匹配"
			}
		}
	}
	return "", ""
}

func windowsSameGUID(a, b string) bool {
	return a == "" || b == "" || strings.EqualFold(a, b)
}

func windowsImage(image string) string {
	return path.Clean(pathNormalize(image, true))
}

func windowsAbsoluteFile(file string) bool {
	if strings.HasPrefix(file, "//") {
		host, rest, _ := strings.Cut(file[2:], "/")
		share, name, _ := strings.Cut(rest, "/")
		return host != "" && share != "" && name != ""
	}
	return len(file) > 3 && file[0] >= 'a' && file[0] <= 'z' && file[1:3] == ":/"
}

func windowsFilePath(file string) string {
	cleaned := path.Clean(file)
	if strings.HasPrefix(file, "//") {
		return "/" + cleaned
	}
	return cleaned
}

func windowsPersistenceReference(a, b pathFinding) string {
	for _, file := range append(pathCommandFields(pathNormalize(a.command, true)), pathNormalize(a.file, true)) {
		if !windowsAbsoluteFile(file) {
			continue
		}
		switch path.Base(file) {
		case "cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "wscript.exe", "cscript.exe", "mshta.exe":
			continue
		}
		for _, target := range pathCommandFields(pathNormalize(b.command, true)) {
			if windowsAbsoluteFile(target) && windowsFilePath(target) == windowsFilePath(file) {
				return windowsFilePath(file)
			}
		}
	}
	return ""
}

func linkWindowsPathContext(fs []pathFinding, direct func(int, int) bool) {
	processes := map[int32][]int{}
	var entries []int
	for i, f := range fs {
		switch f.Kind {
		case "WindowsProcess":
			processes[f.win.PID] = append(processes[f.win.PID], i)
		case "WindowsLogon", "WindowsAccount":
			entries = append(entries, i)
		}
	}
	for _, indices := range processes {
		slices.SortStableFunc(indices, func(i, j int) int {
			switch {
			case fs[i].Unix < fs[j].Unix:
				return 1
			case fs[i].Unix > fs[j].Unix:
				return -1
			default:
				return 0
			}
		})
	}
	for i, f := range fs {
		switch f.Kind {
		case "WindowsProcess", "WindowsConnection":
			pid, guid := f.win.ParentPID, f.win.ParentGUID
			if f.Kind == "WindowsConnection" {
				pid, guid = f.win.PID, f.win.ProcessGUID
			}
			for _, j := range processes[pid] {
				p := fs[j]
				if j == i || p.Unix > f.Unix {
					continue
				}
				if !windowsPathOrdered(p, f) {
					break
				}
				if guid != "" && p.win.ProcessGUID != "" && !windowsSameGUID(guid, p.win.ProcessGUID) {
					break
				}
				direct(j, i)
				break
			}
		case "WindowsLogon", "WindowsAccount":
			prior := -1
			for _, j := range entries {
				if j != i && (prior < 0 || fs[j].Unix > fs[prior].Unix) {
					if relation, _ := windowsPathLink(fs[j], f); relation != "" {
						prior = j
					}
				}
			}
			if prior >= 0 {
				direct(prior, i)
			}
		}
	}
}
