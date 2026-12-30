package persistence

import (
	"strings"

	"golang.org/x/sys/windows/registry"

	"guardian/collector/shared"
	"guardian/model"
)

// 本文件实现 Windows「高级持久化」检测，补充常规 Run 键/计划任务/服务之外、
// 攻击者常用的隐蔽持久化与劫持手法，全部基于注册表只读访问（纯 Go，零新依赖）：
//   - IFEO 映像劫持（含 sethc/utilman 等辅助功能「粘滞键后门」）
//   - SilentProcessExit 监视进程拉起
//   - AppInit_DLLs / AppCertDlls 全局 DLL 注入
//   - 用户级 COM 劫持（HKCU\...\CLSID\InprocServer32）
//   - Winlogon 扩展项（Taskman / GinaDLL / AppSetup / Notify）
//   - LSA 安全/认证/通知包劫持（凭据窃取 SSP、密码过滤器）

// accessibilityBins 登录界面可被「粘滞键 / 辅助功能后门」利用的系统辅助程序。
// 对其设置 IFEO Debugger，即可在未登录的锁屏/登录界面以 SYSTEM 权限拉起 shell。
var accessibilityBins = map[string]bool{
	"sethc.exe": true, "utilman.exe": true, "osk.exe": true,
	"magnify.exe": true, "narrator.exe": true, "displayswitch.exe": true,
	"atbroker.exe": true,
}

// userWritablePath 判断 DLL/EXE 是否落在用户可写 / 可疑目录（COM 劫持、AppInit 等的强信号）。
func userWritablePath(p string) bool {
	if shared.InTempDir(p) {
		return true
	}
	lp := strings.ToLower(p)
	for _, m := range []string{
		`\appdata\`, `\users\public\`, `\programdata\`, `\downloads\`,
		`\desktop\`, `\documents\`, `\public\`,
	} {
		if strings.Contains(lp, m) {
			return true
		}
	}
	return false
}

// collectIFEO 检测 Image File Execution Options 的 Debugger 劫持，
// 以及对辅助功能程序的粘滞键后门。
func collectIFEO() []model.PersistenceItem {
	paths := []struct{ path, label string }{
		{`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`, `HKLM\...\Image File Execution Options`},
		{`SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`, `HKLM\Wow6432Node\...\Image File Execution Options`},
	}
	var out []model.PersistenceItem
	for _, p := range paths {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, p.path, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		subs, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, exe := range subs {
			sk, err := registry.OpenKey(registry.LOCAL_MACHINE, p.path+`\`+exe, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			dbg, _, _ := sk.GetStringValue("Debugger")
			sk.Close()
			if strings.TrimSpace(dbg) == "" {
				continue
			}
			item := shared.NewPersistItem("IFEO 映像劫持", exe, dbg, p.label+`\`+exe, "")
			item = shared.BumpPersistence(item, 65, "IFEO Debugger 劫持：运行 "+exe+" 时将改为执行该调试器命令")
			if accessibilityBins[strings.ToLower(exe)] {
				item = shared.BumpPersistence(item, 30, "目标为辅助功能程序（粘滞键/Utilman 后门），登录界面即可触发 SYSTEM 权限后门")
			}
			out = append(out, item)
		}
	}
	out = append(out, collectSilentProcessExit()...)
	return out
}

// collectSilentProcessExit 检测 SilentProcessExit 监视：目标进程退出时拉起 MonitorProcess，可作持久化。
func collectSilentProcessExit() []model.PersistenceItem {
	const path = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	subs, _ := k.ReadSubKeyNames(-1)
	k.Close()
	var out []model.PersistenceItem
	for _, exe := range subs {
		sk, err := registry.OpenKey(registry.LOCAL_MACHINE, path+`\`+exe, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		mon, _, monErr := sk.GetStringValue("MonitorProcess")
		sk.Close()
		if monErr != nil || strings.TrimSpace(mon) == "" {
			continue
		}
		item := shared.NewPersistItem("SilentProcessExit 劫持", exe, mon, `HKLM\...\SilentProcessExit\`+exe, "")
		item = shared.BumpPersistence(item, 60, "SilentProcessExit MonitorProcess：监视进程退出时拉起该程序，常用于持久化/守护")
		out = append(out, item)
	}
	return out
}

// collectAppInitDLLs 检测 AppInit_DLLs / AppCertDlls 全局 DLL 注入持久化。
func collectAppInitDLLs() []model.PersistenceItem {
	var out []model.PersistenceItem
	winPaths := []struct{ path, label string }{
		{`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows`, `HKLM\...\Windows`},
		{`SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows`, `HKLM\Wow6432Node\...\Windows`},
	}
	for _, p := range winPaths {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, p.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		dlls, _, _ := k.GetStringValue("AppInit_DLLs")
		load, _, _ := k.GetIntegerValue("LoadAppInit_DLLs")
		k.Close()
		if strings.TrimSpace(dlls) == "" {
			continue
		}
		item := shared.NewPersistItem("AppInit_DLLs", "AppInit_DLLs", dlls, p.label, "")
		item = shared.BumpPersistence(item, 70, "AppInit_DLLs 非空：所列 DLL 会注入每个加载 user32.dll 的进程（全局注入持久化）")
		if load == 1 {
			item = shared.BumpPersistence(item, 10, "LoadAppInit_DLLs=1（已启用加载）")
		}
		out = append(out, item)
	}

	if k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls`, registry.QUERY_VALUE); err == nil {
		names, _ := k.ReadValueNames(-1)
		for _, n := range names {
			v, _, _ := k.GetStringValue(n)
			if strings.TrimSpace(v) == "" {
				continue
			}
			item := shared.NewPersistItem("AppCertDlls", n, v, `HKLM\...\Session Manager\AppCertDlls`, "")
			item = shared.BumpPersistence(item, 70, "AppCertDlls 注入：该 DLL 会加载进所有调用 CreateProcess 等 API 的进程")
			out = append(out, item)
		}
		k.Close()
	}
	return out
}

// collectCOMHijack 检测用户级 COM 劫持：HKCU 下覆盖 CLSID 的 InprocServer32/LocalServer32，
// 因 HKCU 优先于 HKLM 解析而被加载。为降误报，仅对落在用户可写位置或脚本化加载的项告警。
func collectCOMHijack() []model.PersistenceItem {
	const base = `Software\Classes\CLSID`
	k, err := registry.OpenKey(registry.CURRENT_USER, base, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	clsids, _ := k.ReadSubKeyNames(-1)
	k.Close()

	var out []model.PersistenceItem
	for _, clsid := range clsids {
		for _, server := range []string{"InprocServer32", "LocalServer32"} {
			sk, err := registry.OpenKey(registry.CURRENT_USER, base+`\`+clsid+`\`+server, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			val, _, _ := sk.GetStringValue("") // 默认值 = DLL/EXE 路径
			sk.Close()
			val = strings.TrimSpace(val)
			if val == "" {
				continue
			}
			low := strings.ToLower(val)
			scripted := strings.Contains(low, "scrobj.dll") || strings.Contains(low, "mshta") ||
				strings.Contains(low, "rundll32") || strings.Contains(low, "regsvr32") ||
				strings.Contains(low, "powershell") || strings.Contains(low, "scriptlet")
			if !userWritablePath(low) && !scripted {
				continue
			}
			item := shared.NewPersistItem("COM 劫持", clsid, val, `HKCU\`+base+`\`+clsid+`\`+server, "")
			reason := "HKCU COM 对象指向用户可写位置：用户级 COM 劫持，优先于 HKLM 被加载"
			if scripted {
				reason = "HKCU COM 对象指向脚本化加载器（scrobj/mshta/rundll32 等）：脚本型 COM 劫持"
			}
			out = append(out, shared.BumpPersistence(item, 55, reason))
		}
	}
	return out
}

// collectWinlogonExtra 检测 Winlogon 的扩展持久化值（Shell/Userinit 已在基础采集中覆盖）：
// Taskman / GinaDLL / AppSetup 以及 Notify 事件处理 DLL。
func collectWinlogonExtra() []model.PersistenceItem {
	const path = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`
	var out []model.PersistenceItem

	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE); err == nil {
		extra := []struct {
			value, desc string
			score       int
		}{
			{"Taskman", "Winlogon Taskman 非默认：登录后自动运行该程序（替换任务管理器位置）", 60},
			{"GinaDLL", "Winlogon GinaDLL 非空：自定义 GINA，常用于凭据窃取/登录劫持", 65},
			{"AppSetup", "Winlogon AppSetup 非空：登录时执行的程序", 55},
		}
		for _, e := range extra {
			v, _, err := k.GetStringValue(e.value)
			if err != nil || strings.TrimSpace(v) == "" {
				continue
			}
			item := shared.NewPersistItem("Winlogon", e.value, v, `HKLM\...\Winlogon`, "")
			out = append(out, shared.BumpPersistence(item, e.score, e.desc))
		}
		k.Close()
	}

	if nk, err := registry.OpenKey(registry.LOCAL_MACHINE, path+`\Notify`, registry.ENUMERATE_SUB_KEYS); err == nil {
		subs, _ := nk.ReadSubKeyNames(-1)
		nk.Close()
		for _, s := range subs {
			sk, err := registry.OpenKey(registry.LOCAL_MACHINE, path+`\Notify\`+s, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			dll, _, _ := sk.GetStringValue("DllName")
			sk.Close()
			if strings.TrimSpace(dll) == "" {
				continue
			}
			item := shared.NewPersistItem("Winlogon Notify", s, dll, `HKLM\...\Winlogon\Notify\`+s, "")
			out = append(out, shared.BumpPersistence(item, 60, "Winlogon Notify 事件处理 DLL：登录/锁屏等事件触发加载（持久化）"))
		}
	}
	return out
}

// lsaKnownPackages 已知良性的 LSA 包名（小写、去 .dll 后缀），不在表中的视为可疑。
var lsaKnownPackages = map[string]bool{
	"msv1_0": true, "kerberos": true, "schannel": true, "wdigest": true,
	"tspkg": true, "pku2u": true, "cloudap": true, "negotiate": true,
	"ntlm": true, "scecli": true, "rassfm": true, "rasadhlp": true,
	"livessp": true, "wsauth": true, "lsasrv": true, "ctxgina": true,
}

// collectLSAPackages 检测 LSA 安全/认证/通知包劫持：
// 自定义 SSP（凭据窃取，如 mimikatz memssp）、认证包、密码过滤器 DLL。
func collectLSAPackages() []model.PersistenceItem {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Lsa`, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()

	var out []model.PersistenceItem
	checks := []struct {
		value, desc string
		score       int
	}{
		{"Security Packages", "LSA Security Package（SSP）异常：可能为凭据窃取 SSP（如 mimikatz memssp）", 70},
		{"Authentication Packages", "LSA Authentication Package 异常：自定义认证包可截获登录凭据", 70},
		{"Notification Packages", "LSA Notification Package 异常：密码过滤器 DLL 可明文捕获改密", 65},
	}
	for _, c := range checks {
		vals, _, e := k.GetStringsValue(c.value)
		if e != nil {
			continue
		}
		for _, v := range vals {
			if !isUnknownLSAPackage(v) {
				continue
			}
			item := shared.NewPersistItem("LSA 包劫持", c.value, v, `HKLM\...\Control\Lsa`, "")
			out = append(out, shared.BumpPersistence(item, c.score, c.desc))
		}
	}
	return out
}

func isUnknownLSAPackage(value string) bool {
	name := strings.TrimSpace(strings.Trim(strings.TrimSpace(value), `"`))
	name = strings.TrimSuffix(strings.ToLower(name), ".dll")
	return name != "" && !lsaKnownPackages[name]
}
