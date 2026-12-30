//go:build windows

package forensics

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows/registry"

	"guardian/collector/shared"
	"guardian/model"
)

// filetimeToStr 已移至 wintime.go（不带平台标签，便于对纪元换算做测试）。

// execArtSuspicious 复用 Amcache 的可疑目录 + 攻击工具名判定，返回(是否上报, 风险级, 原因)。
func execArtSuspicious(path string) (bool, model.RiskLevel, string) {
	lp := strings.ToLower(path)
	if hit, ok := shared.MatchAny(lp, execSuspectNames); ok {
		return true, model.RiskMedium, "执行了攻击/红队工具: " + hit
	}
	if AmcacheSuspicious(path) {
		return true, model.RiskLow, "可疑目录下程序的执行痕迹"
	}
	return false, model.RiskInfo, ""
}

// collectBAM 解析 BAM/DAM（后台活动管理器）记录的程序「最后一次运行时间」——强执行证据。
func collectBAM() []model.ExecArtifactItem {
	var out []model.ExecArtifactItem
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
				it := model.ExecArtifactItem{Source: "BAM", Name: name, Detail: "最后运行: " + n, Time: shared.FiletimeToStr(val), RiskLevel: lvl}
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
func collectMUICache() []model.ExecArtifactItem {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache`, registry.READ)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadValueNames(-1)
	var out []model.ExecArtifactItem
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
		it := model.ExecArtifactItem{Source: "MUICache", Name: name, Detail: "运行过(MUICache): " + path, RiskLevel: lvl}
		if reason != "" {
			it.RiskReasons = []string{reason}
		}
		out = append(out, it)
	}
	return out
}

// collectRDPClientHistory 本机作为客户端「连出」过的 RDP 目标（横向移动线索 T1021.001）。
func collectRDPClientHistory() []model.ExecArtifactItem {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Terminal Server Client\Servers`, registry.READ)
	if err != nil {
		return nil
	}
	defer k.Close()
	servers, _ := k.ReadSubKeyNames(-1)
	var out []model.ExecArtifactItem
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
		out = append(out, model.ExecArtifactItem{Source: "RDP-Client", Name: s, Detail: detail, RiskLevel: model.RiskInfo,
			RiskReasons: []string{"出站 RDP 连接历史，横向移动线索 T1021.001"}})
	}
	return out
}

// collectRecentLNK 解析各用户「最近访问」快捷方式的目标和参数。
func collectRecentLNK() []model.ExecArtifactItem {
	src := shared.SourceFor(model.DimExecArtifacts, "RecentLNK")
	var out []model.ExecArtifactItem
	for _, u := range windowsForensicsUsers(src) {
		recent := filepath.Join(u, `AppData\Roaming\Microsoft\Windows\Recent`)
		readWinArtifactDir(src, recent, 200, func(name string) bool {
			return strings.HasSuffix(strings.ToLower(name), ".lnk")
		}, func(name, mt string, data []byte) bool {
			out = append(out, LNKToItem(name[:len(name)-4], mt, data))
			_, ok := ParseLNK(data)
			return ok
		})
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
func collectRecentApps() []model.ExecArtifactItem {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Search\RecentApps`, registry.READ)
	if err != nil {
		return nil
	}
	defer k.Close()
	subs, _ := k.ReadSubKeyNames(-1)
	var out []model.ExecArtifactItem
	for _, g := range subs {
		sk, e := registry.OpenKey(k, g, registry.READ)
		if e != nil {
			continue
		}
		appid, _, _ := sk.GetStringValue("AppId")
		lc, _, _ := sk.GetIntegerValue("LaunchCount")
		t := ""
		if b, _, e2 := sk.GetBinaryValue("LastAccessTime"); e2 == nil {
			t = shared.FiletimeToStr(b)
		} else if q, _, e3 := sk.GetIntegerValue("LastAccessTime"); e3 == nil {
			var bb [8]byte
			binary.LittleEndian.PutUint64(bb[:], q)
			t = shared.FiletimeToStr(bb[:])
		}
		sk.Close()
		if appid == "" {
			continue
		}
		name := appid
		if i := strings.LastIndexAny(appid, `\/`); i >= 0 {
			name = appid[i+1:]
		}
		it := model.ExecArtifactItem{Source: "RecentApps", Name: name, Detail: fmt.Sprintf("运行 %d 次: %s", lc, appid), Time: t, RiskLevel: model.RiskInfo}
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
func collectRecentDocs() []model.ExecArtifactItem {
	base := `Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`
	keys := []string{base}
	if rk, e := registry.OpenKey(registry.CURRENT_USER, base, registry.READ); e == nil {
		subs, _ := rk.ReadSubKeyNames(-1)
		for _, s := range subs {
			keys = append(keys, base+`\`+s)
		}
		rk.Close()
	}
	var out []model.ExecArtifactItem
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
			it := model.ExecArtifactItem{Source: "RecentDocs", Name: fn, Detail: "最近打开文档: " + fn, RiskLevel: model.RiskInfo}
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

// collectJumpLists 解析各用户 JumpList 中的快捷方式目标和参数。
func collectJumpLists() []model.ExecArtifactItem {
	src := shared.SourceFor(model.DimExecArtifacts, "JumpList")
	var out []model.ExecArtifactItem
	for _, u := range windowsForensicsUsers(src) {
		for _, sub := range []string{
			`AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations`,
			`AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations`,
		} {
			readWinArtifactDir(src, filepath.Join(u, sub), 200, func(name string) bool {
				name = strings.ToLower(name)
				return strings.HasSuffix(name, ".automaticdestinations-ms") || strings.HasSuffix(name, ".customdestinations-ms")
			}, func(name, mt string, data []byte) bool {
				appid := strings.ToLower(strings.SplitN(name, ".", 2)[0])
				items, ok := parseJumpList(name, jumplistAppID[appid], mt, data)
				out = append(out, items...)
				return ok
			})
		}
	}
	return out
}

// collectRDPBitmapCache 列出 RDP 客户端位图缓存文件（可离线雕刻还原远程会话画面）。
func collectRDPBitmapCache() []model.ExecArtifactItem {
	users, _ := filepath.Glob(`C:\Users\*`)
	var out []model.ExecArtifactItem
	for _, u := range users {
		caches, _ := filepath.Glob(filepath.Join(u, `AppData\Local\Microsoft\Terminal Server Client\Cache\*`))
		for _, c := range caches {
			fi, e := os.Stat(c)
			if e != nil || fi.IsDir() {
				continue
			}
			out = append(out, model.ExecArtifactItem{Source: "RDP-BitmapCache", Name: filepath.Base(c),
				Detail: "RDP 客户端位图缓存: " + c, Time: fi.ModTime().Format("2006-01-02 15:04:05"), RiskLevel: model.RiskInfo,
				RiskReasons: []string{"RDP 位图缓存存在，证明用过 RDP 客户端，可用 bmc-tools 离线还原远程屏幕画面"}})
		}
	}
	return out
}

// collectShellBags 报告 ShellBags 存在性（文件夹访问历史；完整路径还原需离线解析器）。
func collectShellBags() []model.ExecArtifactItem {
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
	return []model.ExecArtifactItem{{Source: "ShellBags", Name: "BagMRU",
		Detail:    fmt.Sprintf("ShellBags 存在 %d 个顶层条目（文件夹访问历史，含已删除/外接设备/网络路径）；完整路径还原建议用离线 SBECmd 解析", cnt),
		RiskLevel: model.RiskInfo, RiskReasons: []string{"ShellBags 是文件夹访问历史的关键用户活动取证源"}}}
}
