//go:build windows

package host

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectSilverFoxArtifacts 主动检查银狐(ValleyRAT/Winos)特有的注册表键与落地文件/目录。
// 命中即作为「银狐木马」高危持久化项上报。注意区分正常存在但被劫持的键（如 mscfile）。
func CollectSilverFoxArtifacts() []model.PersistenceItem {
	var out []model.PersistenceItem

	// 1) 银狐特有、干净系统上不存在的键（命中即可疑）。
	type regCheck struct {
		root  registry.Key
		path  string
		value string // 非空则要求该 value 存在
		desc  string
	}
	checks := []regCheck{
		{registry.CURRENT_USER, `Console\1`, "d33f351a4aeea5e608853d1a56661059", `ValleyRAT shellcode 存放键 HKCU\Console\1`},
		{registry.CURRENT_USER, `SOFTWARE\IpDates_info`, "", `ValleyRAT 配置键 HKCU\SOFTWARE\IpDates_info`},
	}
	for _, c := range checks {
		k, err := registry.OpenKey(c.root, c.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		hit := true
		if c.value != "" {
			if _, _, e := k.GetValue(c.value, nil); e != nil {
				hit = false
			}
		}
		k.Close()
		if hit {
			item := shared.NewPersistItem("银狐木马", filepath.Base(c.path), c.path, "注册表", "")
			item = shared.BumpPersistence(item, 90, "⚠ "+SilverFoxTag+"："+c.desc)
			out = append(out, item)
		}
	}

	// 2) mscfile 劫持：该键系统默认存在且指向 mmc.exe，仅当默认命令被改写为非 mmc 时才可疑。
	for _, root := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		k, err := registry.OpenKey(root, `Software\Classes\mscfile\Shell\Open\Command`, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		def, _, e := k.GetStringValue("")
		k.Close()
		if e == nil && strings.TrimSpace(def) != "" && !strings.Contains(strings.ToLower(def), "mmc") {
			item := shared.NewPersistItem("银狐木马", `mscfile\Shell\Open\Command`, def, "注册表", "")
			item = shared.BumpPersistence(item, 90, "⚠ "+SilverFoxTag+"：mscfile 默认命令被劫持(非 mmc.exe)")
			out = append(out, item)
		}
	}

	// 3) 银狐特有的落地文件 / 目录。
	files := []string{
		`C:\ProgramData\CfServerSoftwareDistribution\WindowsEvent.exe`,
		`C:\ProgramData\Microsoft\System\System.exe`,
	}
	if pub := os.Getenv("PUBLIC"); pub != "" {
		files = append(files, filepath.Join(pub, `Documents\WindowsData`))
	}
	if ad := os.Getenv("APPDATA"); ad != "" {
		files = append(files, filepath.Join(ad, "trvePath"))
	}
	for _, f := range files {
		if _, err := os.Stat(f); err == nil {
			item := shared.NewPersistItem("银狐木马", filepath.Base(f), f, filepath.Dir(f), "")
			item = shared.BumpPersistence(item, 90, "⚠ "+SilverFoxTag+"：发现银狐特有落地文件/目录")
			out = append(out, item)
		}
	}
	return out
}
