package persistence

import (
	"fmt"
	"path"
	"strings"

	"guardian/collector/forensics"
	"guardian/collector/shared"
	"guardian/model"
)

type winTaskExec = struct {
	Command   string `xml:"Command"`
	Arguments string `xml:"Arguments"`
}

func scoreWinTaskActions(actions []winTaskExec, relative, filename string) []model.PersistenceItem {
	isMicrosoft := strings.HasPrefix(shared.WinEvidencePath(relative), `microsoft\`)
	var out []model.PersistenceItem
	for _, action := range actions {
		cmd := strings.TrimSpace(action.Command + " " + action.Arguments)
		if cmd == "" {
			continue
		}
		item := shared.NewPersistItem("计划任务", relative, cmd, filename, "")
		if hit := forensics.MatchAttackTool(shared.WinEvidenceBase(strings.Trim(action.Command, `"`))); hit != "" && item.RiskScore == 0 {
			item = shared.BumpPersistence(item, 70, "执行可疑工具: "+hit)
		}
		if item.RiskScore == 0 && forensics.WinExtSuspiciousCommand(cmd) {
			item = shared.BumpPersistence(item, 60, "命中可疑命令特征")
		}
		if !isMicrosoft || item.RiskScore > 0 {
			out = append(out, item)
		}
	}
	return out
}

type winPersistRecord struct {
	Kind, Name, Value, Location, User    string
	SystemRoot                           string
	RegistryRID, EmbeddedRID             string
	Cloned, MissingSD, MissingXML        bool
	Subject, Issuer, Thumbprint          string
	ThumbprintSHA256, RegistryThumbprint string
	Expired                              bool
}

func winSystemBinary(value, root string) bool {
	value = strings.Trim(shared.WinEvidencePath(value), `"`)
	root = strings.TrimRight(shared.WinEvidencePath(root), `\`)
	if root == "" {
		return false
	}
	for _, prefix := range []string{`%systemroot%\`, `%windir%\`, `\systemroot\`} {
		if strings.HasPrefix(value, prefix) {
			value = root + `\` + strings.TrimPrefix(value, prefix)
			break
		}
	}
	value = strings.TrimPrefix(strings.TrimPrefix(value, `\??\`), `\\?\`)
	normalized := strings.ReplaceAll(path.Clean(strings.ReplaceAll(value, `\`, "/")), "/", `\`)
	return strings.HasPrefix(normalized, root+`\system32\`) || strings.HasPrefix(normalized, root+`\syswow64\`)
}

func scoreWinPersistRecords(rows []winPersistRecord, localUsers []winPersistRecord, localUsersRead bool, orgRoots shared.WinRootThumbprints, authRootRead bool) []model.PersistenceItem {
	var out []model.PersistenceItem
	local := make(map[string]bool)
	for _, user := range localUsers {
		local[strings.ToLower(user.Name)] = true
	}
	ridCounts := make(map[string]int)
	authSHA256, authSHA1 := make(shared.WinRootThumbprints), make(shared.WinRootThumbprints)
	for _, row := range rows {
		if row.Kind == "sam-record" && row.EmbeddedRID != "" {
			ridCounts[row.EmbeddedRID]++
		}
		if row.Kind == "authroot" {
			registry := shared.NormalizeWinRootThumbprint(row.RegistryThumbprint, 40)
			if registry == "" {
				continue
			}
			sha1 := shared.NormalizeWinRootThumbprint(row.Thumbprint, 40)
			sha256 := shared.NormalizeWinRootThumbprint(row.ThumbprintSHA256, 64)
			switch {
			case sha1 == registry && sha256 != "":
				authSHA256[sha256] = true
			case sha1 == "" && sha256 == "":
				authSHA1[registry] = true
			}
		}
	}
	for _, row := range rows {
		var risk shared.RiskAccumulator
		var cat string
		value := row.Value
		switch row.Kind {
		case "servicedll":
			cat = "服务 ServiceDll"
			if value != "" && !winSystemBinary(value, row.SystemRoot) {
				risk.Add(60, "服务 DLL 不在 Windows System32/SysWOW64")
			}
			if shared.WinEvidenceWritable(value) {
				risk.Add(20, "DLL 引用常见可写目录或网络路径")
			}
		case "taskcache":
			cat = "TaskCache 隐藏任务"
			if row.MissingSD {
				risk.Add(85, "TaskCache 任务缺少 SD 安全描述符")
			}
			if row.MissingXML {
				name := strings.TrimPrefix(shared.WinEvidencePath(row.Name), `\`)
				if strings.HasPrefix(name, `microsoft\windows\`) || name == `microsoft\onecore\directx\directxdatabaseupdater` {
					if !row.MissingSD {
						cat = "TaskCache 残留任务"
					}
					risk.Add(15, "Windows 任务缓存项缺少磁盘任务文件，可能是残留记录")
				} else {
					risk.Add(65, "TaskCache 任务缺少磁盘任务文件")
				}
			}
		case "sam-record":
			cat = "SAM 克隆账号"
			value = fmt.Sprintf("注册表 RID=%s；F 记录 RID=%s", row.RegistryRID, row.EmbeddedRID)
			if row.EmbeddedRID != "" && row.RegistryRID != row.EmbeddedRID {
				risk.Add(85, "SAM F 记录 RID 与注册表 RID 不一致")
			}
			if row.EmbeddedRID != "" && ridCounts[row.EmbeddedRID] > 1 {
				risk.Add(70, "多个 SAM 记录包含同一 RID")
			}
			if row.Cloned {
				risk.Add(80, "多个 SAM 账号使用相同的 F 记录")
			}
		case "sam-name", "local-user":
			cat = "SAM 影子账号"
			if row.Kind == "sam-name" && localUsersRead && !local[strings.ToLower(row.Name)] {
				risk.Add(80, "账号存在于 SAM Names，但未出现在 Get-LocalUser")
			}
			if strings.HasSuffix(row.Name, "$") {
				risk.Add(55, "本地账号名以 $ 结尾，需核对是否为隐藏账号")
			}
		case "root":
			cat = "根证书"
			sha1 := shared.NormalizeWinRootThumbprint(row.Thumbprint, 40)
			sha256 := shared.NormalizeWinRootThumbprint(row.ThumbprintSHA256, 64)
			if orgRoots[sha256] || orgRoots[sha1] {
				continue
			}
			if sha1 == "" && sha256 == "" && row.RegistryThumbprint == "" {
				continue
			}
			value = fmt.Sprintf("SHA-256=%s；SHA-1=%s；主体=%s；签发者=%s", sha256, sha1, row.Subject, row.Issuer)
			if hit := shared.InterceptionRoot(row.Subject, row.Issuer); hit != "" {
				risk.Add(80, "根证书名称命中已知不安全或可用于 TLS 拦截的 CA 特征: "+hit+"；请核对指纹和授权")
			}
			if authSHA256[sha256] || authSHA1[sha1] || shared.WinBuiltinMicrosoftRoots[sha1] {
				break
			}
			switch {
			case sha1 == "" && sha256 == "":
				value += "；注册表键=" + row.RegistryThumbprint
				risk.Add(45, "无法从根证书内容取得指纹，需核实注册表记录")
			case !authRootRead:
				risk.Add(max(0, 65-risk.Score), "未匹配 Windows 内置根证书参考或组织信任基线，且 Microsoft AuthRoot 参考未完整读取")
			default:
				risk.Add(max(0, 65-risk.Score), "根证书指纹未匹配 Microsoft AuthRoot、Windows 内置根证书参考或组织信任基线")
			}
			if authRootRead && row.Subject != "" && strings.EqualFold(row.Subject, row.Issuer) {
				risk.Add(10, "证书主体与签发者相同；可能为自签名的私有根证书")
			}
			if authRootRead && row.Expired {
				risk.Add(10, "根证书已过期")
			}
		case "autorun":
			cat = "Command Processor AutoRun"
			if strings.TrimSpace(value) != "" {
				risk.Add(55, "启动 cmd.exe 时执行 AutoRun 命令")
			}
		case "defender-extension", "defender-process":
			cat = "Defender 扩展名排除"
			if row.Kind == "defender-process" {
				cat = "Defender 进程排除"
			}
			if row.Name != "" {
				risk.Add(50, "Defender 配置排除项，需核对其范围与来源")
				switch strings.ToLower(strings.TrimLeft(row.Name, ".")) {
				case "*", "*.*", "exe", "dll", "ps1", "bat", "cmd", "vbs", "js", "scr":
					risk.Add(20, "排除范围涉及可执行文件、脚本或通配符")
				}
				if shared.WinEvidenceWritable(row.Name) {
					risk.Add(20, "排除常见可写目录中的进程")
				}
			}
		case "run", "startup", "userstartup", "shell", "userinit", "screensaver", "logon-script":
			cat, risk = scoreWinUserPersistence(row)
		default:
			continue
		}
		if score, n, reasons := risk.Result(); n > 0 {
			out = append(out, model.PersistenceItem{Category: cat, Name: winPersistItemName(row), Command: value, Location: row.Location, User: row.User, RiskLevel: score, RiskScore: n, RiskReasons: reasons})
		}
	}
	return out
}

func winPersistItemName(row winPersistRecord) string {
	switch row.Kind {
	case "run", "startup", "userstartup", "autorun", "shell", "userinit", "screensaver", "logon-script":
		if row.User != "" {
			prefix := row.User + `\`
			if len(row.Name) < len(prefix) || !strings.EqualFold(row.Name[:len(prefix)], prefix) {
				return prefix + row.Name
			}
		}
	}
	return row.Name
}

func scoreWinUserPersistence(row winPersistRecord) (string, shared.RiskAccumulator) {
	var risk shared.RiskAccumulator
	if strings.TrimSpace(row.Value) == "" {
		return "", risk
	}
	cat := "所有用户自启"
	v := shared.WinEvidencePath(strings.TrimSuffix(strings.TrimSpace(row.Value), ","))
	switch row.Kind {
	case "shell":
		cat = "用户 Winlogon Shell"
		root := shared.WinEvidencePath(row.SystemRoot)
		v = strings.Trim(v, `"`)
		if v != "explorer.exe" && (root == "" || v != root+`\explorer.exe`) {
			risk.Add(75, "非默认 Winlogon Shell")
		}
	case "userinit":
		cat = "用户 Winlogon Userinit"
		if shared.WinEvidenceBase(strings.Trim(v, `"`)) != "userinit.exe" || !winSystemBinary(v, row.SystemRoot) {
			risk.Add(75, "非默认 Winlogon Userinit")
		}
	case "screensaver":
		cat = "用户屏保"
		if !winSystemBinary(v, row.SystemRoot) {
			risk.Add(45, "屏保引用非系统目录程序")
		}
	case "logon-script":
		cat = "用户登录脚本"
		risk.Add(55, "配置了 UserInitMprLogonScript")
	case "run", "startup":
		risk.Add(15, "用户配置了自启项")
	case "userstartup":
		cat = "网络启动目录重定向"
		risk.Add(55, "用户启动目录指向网络路径，未访问目标")
	}
	if _, n, _ := risk.Result(); n > 0 {
		item := shared.NewPersistItem(cat, row.Name, row.Value, row.Location, row.User)
		risk.Merge(item.RiskScore, item.RiskReasons)
	}
	return cat, risk
}
