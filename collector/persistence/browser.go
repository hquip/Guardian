package persistence

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

// browserUserDataDirs 返回各 Chromium 系浏览器的 User Data 根目录（含 Chrome/Edge/Brave/Chromium）。
func browserUserDataDirs() []string {
	var dirs []string
	if runtime.GOOS == "windows" {
		if la := os.Getenv("LOCALAPPDATA"); la != "" {
			for _, b := range []string{`Google\Chrome`, `Microsoft\Edge`, `BraveSoftware\Brave-Browser`, `Chromium`, `360ChromeX`, `360Chrome`} {
				dirs = append(dirs, filepath.Join(la, b, "User Data"))
			}
		}
	} else {
		if home, _ := os.UserHomeDir(); home != "" {
			dirs = append(dirs,
				filepath.Join(home, ".config/google-chrome"),
				filepath.Join(home, ".config/microsoft-edge"),
				filepath.Join(home, ".config/chromium"),
				filepath.Join(home, ".config/BraveSoftware/Brave-Browser"),
				filepath.Join(home, "Library/Application Support/Google/Chrome"),
			)
		}
	}
	return dirs
}

// chromeExtLocationName Chrome 扩展安装来源(location 枚举)→ 中文标签。只对"侧载/注入"类判可疑。
func chromeExtLocationName(loc int) (string, bool) {
	switch loc {
	case 3:
		return "注册表外部安装(第三方写注册表注入)", true
	case 4:
		return "未打包加载(开发者模式/--load-extension)", true
	case 8:
		return "命令行加载(--load-extension)", true
	case 2, 6:
		return "外部 preferences 安装", true
	default:
		return "", false // 1=商店内置 5/10=浏览器组件 7/9=企业策略 → 视为正常，不报
	}
}

type chromePrefs struct {
	Extensions struct {
		Settings map[string]struct {
			Location     int    `json:"location"`
			FromWebstore bool   `json:"from_webstore"`
			Path         string `json:"path"`
			Manifest     struct {
				Name            string   `json:"name"`
				Permissions     []string `json:"permissions"`
				HostPermissions []string `json:"host_permissions"`
			} `json:"manifest"`
		} `json:"settings"`
	} `json:"extensions"`
}

// CollectBrowserExt 解析各浏览器 Preferences/Secure Preferences 的扩展安装来源，仅上报「侧载/外部
// 注入」(非官方商店)的扩展——商店扩展一律不报，避免对正常扩展(广告拦截/密码管理等)海量误报。
func CollectBrowserExt() []model.PersistenceItem {
	var out []model.PersistenceItem
	seen := map[string]bool{}
	for _, ud := range browserUserDataDirs() {
		profiles, err := os.ReadDir(ud)
		if err != nil {
			continue
		}
		for _, pf := range profiles {
			if !pf.IsDir() {
				continue
			}
			for _, pref := range []string{"Secure Preferences", "Preferences"} {
				out = append(out, parseChromePrefs(filepath.Join(ud, pf.Name(), pref), seen)...)
			}
		}
	}
	return out
}

func parseChromePrefs(path string, seen map[string]bool) []model.PersistenceItem {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var p chromePrefs
	if json.Unmarshal(data, &p) != nil {
		return nil
	}
	var out []model.PersistenceItem
	for id, e := range p.Extensions.Settings {
		locName, suspicious := chromeExtLocationName(e.Location)
		if !suspicious {
			continue // 仅侧载/外部注入的才上报
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		perms := append(append([]string{}, e.Manifest.Permissions...), e.Manifest.HostPermissions...)
		name := e.Manifest.Name
		if name == "" || strings.HasPrefix(name, "__MSG_") {
			name = id
		}
		cmd := strings.TrimSpace(e.Path + "  权限:" + strings.Join(perms, ","))
		it := shared.NewPersistItem("浏览器扩展", name+" ["+id+"]", cmd, filepath.Dir(path), "")
		it = shared.BumpPersistence(it, 45, "侧载浏览器扩展("+locName+")，非官方商店，疑似手动植入")
		// 侧载 + 高危权限再加权
		lp := strings.ToLower(strings.Join(perms, " "))
		if strings.Contains(lp, "debugger") || strings.Contains(lp, "<all_urls>") || strings.Contains(lp, "nativemessaging") {
			it = shared.BumpPersistence(it, 20, "且具高危权限(debugger/<all_urls>/nativeMessaging)")
		}
		out = append(out, it)
	}
	return out
}
