//go:build windows

package collector

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows/registry"
)

// filetimeToStr 已移至 wintime.go（不带平台标签，便于对纪元换算做测试）。

// execArtSuspicious 复用 Amcache 的可疑目录 + 攻击工具名判定，返回(是否上报, 风险级, 原因)。
func execArtSuspicious(path string) (bool, RiskLevel, string) {
	lp := strings.ToLower(path)
	if hit, ok := matchAny(lp, execSuspectNames); ok {
		return true, RiskMedium, "执行了攻击/红队工具: " + hit
	}
	if amcacheSuspicious(path) {
		return true, RiskLow, "可疑目录下程序的执行痕迹"
	}
	return false, RiskInfo, ""
}

// collectBAM 解析 BAM/DAM（后台活动管理器）记录的程序「最后一次运行时间」——强执行证据。
func collectBAM() []ExecArtifactItem {
	var out []ExecArtifactItem
	for _, base := range []string{
		`SYSTEM\CurrentControlSet\Services\bam\State\UserSettings`,
		`SYSTEM\CurrentControlSet\Services\dam\State\UserSettings`,
	} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, base, registry.READ)
		if err != nil {
			continue
		}
		sids, _ := k.ReadSubKeyNames(-1)
		for _, sid := range sids {
			sk, e := registry.OpenKey(k, sid, registry.READ)
			if e != nil {
				continue
			}
			names, _ := sk.ReadValueNames(-1)
			for _, n := range names {
				if !strings.Contains(n, `\`) {
					continue
				}
				val, _, e2 := sk.GetBinaryValue(n)
				if e2 != nil {
					continue
				}
				report, lvl, reason := execArtSuspicious(n)
				if !report {
					continue
				}
				name := n
				if i := strings.LastIndexAny(n, `\`); i >= 0 {
					name = n[i+1:]
				}
				it := ExecArtifactItem{Source: "BAM", Name: name, Detail: "最后运行: " + n, Time: filetimeToStr(val), RiskLevel: lvl}
				if reason != "" {
					it.RiskReasons = []string{reason + "（BAM 运行时间记录）"}
				}
				out = append(out, it)
			}
			sk.Close()
		}
		k.Close()
	}
	return out
}

// collectMUICache 解析 MUICache（运行过的 GUI 程序留痕）。
func collectMUICache() []ExecArtifactItem {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache`, registry.READ)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadValueNames(-1)
	var out []ExecArtifactItem
	for _, n := range names {
		if !strings.HasSuffix(n, ".FriendlyAppName") {
			continue
		}
		path := strings.TrimSuffix(n, ".FriendlyAppName")
		report, lvl, reason := execArtSuspicious(path)
		if !report {
			continue
		}
		name := path
		if i := strings.LastIndexAny(path, `\/`); i >= 0 {
			name = path[i+1:]
		}
		it := ExecArtifactItem{Source: "MUICache", Name: name, Detail: "运行过(MUICache): " + path, RiskLevel: lvl}
		if reason != "" {
			it.RiskReasons = []string{reason}
		}
		out = append(out, it)
	}
	return out
}

// collectRDPClientHistory 本机作为客户端「连出」过的 RDP 目标（横向移动线索 T1021.001）。
func collectRDPClientHistory() []ExecArtifactItem {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Terminal Server Client\Servers`, registry.READ)
	if err != nil {
		return nil
	}
	defer k.Close()
	servers, _ := k.ReadSubKeyNames(-1)
	var out []ExecArtifactItem
	for _, s := range servers {
		hint := ""
		if sk, e := registry.OpenKey(k, s, registry.READ); e == nil {
			hint, _, _ = sk.GetStringValue("UsernameHint")
			sk.Close()
		}
		detail := "曾从本机 RDP 连出到 " + s
		if hint != "" {
			detail += "（用户: " + hint + "）"
		}
		out = append(out, ExecArtifactItem{Source: "RDP-Client", Name: s, Detail: detail, RiskLevel: RiskInfo,
			RiskReasons: []string{"出站 RDP 连接历史，横向移动线索 T1021.001"}})
	}
	return out
}

// collectRecentLNK 列出各用户「最近访问」快捷方式名（含可疑脚本/可执行扩展时升级）。
func collectRecentLNK() []ExecArtifactItem {
	users, _ := filepath.Glob(`C:\Users\*`)
	var out []ExecArtifactItem
	n := 0
	for _, u := range users {
		recent := filepath.Join(u, `AppData\Roaming\Microsoft\Windows\Recent`)
		lnks, _ := filepath.Glob(filepath.Join(recent, "*.lnk"))
		for _, l := range lnks {
			if n >= 200 {
				return out
			}
			base := strings.TrimSuffix(filepath.Base(l), ".lnk")
			mt := ""
			if fi, e := os.Stat(l); e == nil {
				mt = fi.ModTime().Format("2006-01-02 15:04:05")
			}
			it := ExecArtifactItem{Source: "Recent", Name: base, Detail: "最近访问: " + base, Time: mt, RiskLevel: RiskInfo}
			lb := strings.ToLower(base)
			for _, ext := range []string{".ps1", ".bat", ".vbs", ".js", ".hta", ".scr", ".exe"} {
				if strings.HasSuffix(lb, ext) {
					it.RiskLevel = RiskLow
					it.RiskReasons = []string{"最近打开了脚本/可执行文件"}
					break
				}
			}
			out = append(out, it)
			n++
		}
	}
	return out
}

// utf16Lead 从二进制 blob 起始处读出一段 UTF-16LE 字符串（到 NUL 结束），用于 RecentDocs 文件名抽取。
func utf16Lead(b []byte) string {
	var u []uint16
	for i := 0; i+1 < len(b); i += 2 {
		c := uint16(b[i]) | uint16(b[i+1])<<8
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return strings.TrimSpace(string(utf16.Decode(u)))
}

// collectRecentApps 解析 RecentApps（开始菜单/搜索记录的程序运行次数与最后访问时间）。
func collectRecentApps() []ExecArtifactItem {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Search\RecentApps`, registry.READ)
	if err != nil {
		return nil
	}
	defer k.Close()
	subs, _ := k.ReadSubKeyNames(-1)
	var out []ExecArtifactItem
	for _, g := range subs {
		sk, e := registry.OpenKey(k, g, registry.READ)
		if e != nil {
			continue
		}
		appid, _, _ := sk.GetStringValue("AppId")
		lc, _, _ := sk.GetIntegerValue("LaunchCount")
		t := ""
		if b, _, e2 := sk.GetBinaryValue("LastAccessTime"); e2 == nil {
			t = filetimeToStr(b)
		} else if q, _, e3 := sk.GetIntegerValue("LastAccessTime"); e3 == nil {
			var bb [8]byte
			binary.LittleEndian.PutUint64(bb[:], q)
			t = filetimeToStr(bb[:])
		}
		sk.Close()
		if appid == "" {
			continue
		}
		name := appid
		if i := strings.LastIndexAny(appid, `\/`); i >= 0 {
			name = appid[i+1:]
		}
		it := ExecArtifactItem{Source: "RecentApps", Name: name, Detail: fmt.Sprintf("运行 %d 次: %s", lc, appid), Time: t, RiskLevel: RiskInfo}
		if report, lvl, reason := execArtSuspicious(appid); report {
			it.RiskLevel = lvl
			if reason != "" {
				it.RiskReasons = []string{reason}
			}
		}
		out = append(out, it)
	}
	return out
}

// collectRecentDocs 解析 RecentDocs（最近打开文档；值为二进制，起始为 UTF-16 文件名）。
func collectRecentDocs() []ExecArtifactItem {
	base := `Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`
	keys := []string{base}
	if rk, e := registry.OpenKey(registry.CURRENT_USER, base, registry.READ); e == nil {
		subs, _ := rk.ReadSubKeyNames(-1)
		for _, s := range subs {
			keys = append(keys, base+`\`+s)
		}
		rk.Close()
	}
	var out []ExecArtifactItem
	for _, kp := range keys {
		k, e := registry.OpenKey(registry.CURRENT_USER, kp, registry.READ)
		if e != nil {
			continue
		}
		names, _ := k.ReadValueNames(-1)
		for _, n := range names {
			if n == "MRUListEx" || n == "" {
				continue
			}
			b, _, e2 := k.GetBinaryValue(n)
			if e2 != nil || len(b) < 2 {
				continue
			}
			fn := utf16Lead(b)
			if fn == "" {
				continue
			}
			it := ExecArtifactItem{Source: "RecentDocs", Name: fn, Detail: "最近打开文档: " + fn, RiskLevel: RiskInfo}
			if report, lvl, reason := execArtSuspicious(fn); report {
				it.RiskLevel = lvl
				if reason != "" {
					it.RiskReasons = []string{reason}
				}
			}
			out = append(out, it)
		}
		k.Close()
	}
	return out
}

// jumplistAppID 常见 JumpList AppID -> 应用名（用于点名高价值的远程/执行类应用）。
var jumplistAppID = map[string]string{
	"1bc392b8e104a00e": "mstsc(RDP)", "a8c43ed8d4d5b8e1": "mstsc(RDP)",
	"9b9cdc69c1c24e2b": "notepad", "b0459de4674aab56": "cmd",
	"d2e5295f5dca0a5d": "powershell", "8839ed0cb6a89cd9": "powershell_ise",
	"5d696d521de238c3": "chrome", "9839aec31243a928": "explorer",
}

// collectJumpLists 列出各用户 JumpList（自动/自定义跳转列表）文件；命中远程/执行类 AppID 升级。
func collectJumpLists() []ExecArtifactItem {
	users, _ := filepath.Glob(`C:\Users\*`)
	var out []ExecArtifactItem
	for _, u := range users {
		for _, sub := range []string{
			`AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations`,
			`AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations`,
		} {
			files, _ := filepath.Glob(filepath.Join(u, sub, "*"))
			for _, f := range files {
				bn := filepath.Base(f)
				appid := strings.ToLower(strings.SplitN(bn, ".", 2)[0])
				app := jumplistAppID[appid]
				mt := ""
				if fi, e := os.Stat(f); e == nil {
					mt = fi.ModTime().Format("2006-01-02 15:04:05")
				}
				name := appid
				detail := "JumpList: " + bn
				if app != "" {
					name = app
					detail = "JumpList[" + app + "]: " + bn
				}
				it := ExecArtifactItem{Source: "JumpList", Name: name, Detail: detail + "（完整跳转项建议用 JLECmd 离线解析）", Time: mt, RiskLevel: RiskInfo}
				if strings.Contains(app, "mstsc") || strings.Contains(app, "powershell") || app == "cmd" {
					it.RiskLevel = RiskLow
					it.RiskReasons = []string{"远程/执行类应用的 JumpList 活动记录"}
				}
				out = append(out, it)
			}
		}
	}
	return out
}

// collectRDPBitmapCache 列出 RDP 客户端位图缓存文件（可离线雕刻还原远程会话画面）。
func collectRDPBitmapCache() []ExecArtifactItem {
	users, _ := filepath.Glob(`C:\Users\*`)
	var out []ExecArtifactItem
	for _, u := range users {
		caches, _ := filepath.Glob(filepath.Join(u, `AppData\Local\Microsoft\Terminal Server Client\Cache\*`))
		for _, c := range caches {
			fi, e := os.Stat(c)
			if e != nil || fi.IsDir() {
				continue
			}
			out = append(out, ExecArtifactItem{Source: "RDP-BitmapCache", Name: filepath.Base(c),
				Detail: "RDP 客户端位图缓存: " + c, Time: fi.ModTime().Format("2006-01-02 15:04:05"), RiskLevel: RiskInfo,
				RiskReasons: []string{"RDP 位图缓存存在，证明用过 RDP 客户端，可用 bmc-tools 离线还原远程屏幕画面"}})
		}
	}
	return out
}

// collectShellBags 报告 ShellBags 存在性（文件夹访问历史；完整路径还原需离线解析器）。
func collectShellBags() []ExecArtifactItem {
	cnt := 0
	for _, kp := range []string{
		`Software\Microsoft\Windows\Shell\BagMRU`,
		`Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU`,
	} {
		if k, e := registry.OpenKey(registry.CURRENT_USER, kp, registry.READ); e == nil {
			if s, e2 := k.ReadSubKeyNames(-1); e2 == nil {
				cnt += len(s)
			}
			k.Close()
		}
	}
	if cnt == 0 {
		return nil
	}
	return []ExecArtifactItem{{Source: "ShellBags", Name: "BagMRU",
		Detail:    fmt.Sprintf("ShellBags 存在 %d 个顶层条目（文件夹访问历史，含已删除/外接设备/网络路径）；完整路径还原建议用离线 SBECmd 解析", cnt),
		RiskLevel: RiskInfo, RiskReasons: []string{"ShellBags 是文件夹访问历史的关键用户活动取证源"}}}
}
