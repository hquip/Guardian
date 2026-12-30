package collector

import (
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows/registry"
)

// CollectPersistence 采集 Windows 自启/持久化项：
// 注册表 Run/RunOnce、Winlogon、启动文件夹、计划任务、第三方自启服务。
func CollectPersistence() []PersistenceItem {
	var items []PersistenceItem
	items = append(items, collectRunKeys()...)
	items = append(items, collectWinlogon()...)
	items = append(items, collectWinlogonExtra()...)
	items = append(items, collectStartupFolders()...)
	items = append(items, collectScheduledTasks()...)
	items = append(items, collectAutoServices()...)
	items = append(items, collectIFEO()...)
	items = append(items, collectAppInitDLLs()...)
	items = append(items, collectCOMHijack()...)
	items = append(items, collectLSAPackages()...)
	items = append(items, collectWMIPersistence()...)
	items = append(items, collectDrivers()...)
	items = append(items, collectFilelessInjection()...)
	if items == nil {
		items = []PersistenceItem{}
	}
	return sortPersistence(items)
}

type runKeyLoc struct {
	root  registry.Key
	path  string
	label string
}

func collectRunKeys() []PersistenceItem {
	locs := []runKeyLoc{
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, `HKLM\...\Run`},
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`, `HKLM\...\RunOnce`},
		{registry.LOCAL_MACHINE, `SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`, `HKLM\Wow6432Node\...\Run`},
		{registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, `HKCU\...\Run`},
		{registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`, `HKCU\...\RunOnce`},
	}
	var out []PersistenceItem
	for _, loc := range locs {
		k, err := registry.OpenKey(loc.root, loc.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, _ := k.ReadValueNames(-1)
		for _, name := range names {
			val, _, err := k.GetStringValue(name)
			if err != nil {
				continue
			}
			out = append(out, newPersistItem("注册表自启", name, val, loc.label, ""))
		}
		k.Close()
	}
	return out
}

func collectWinlogon() []PersistenceItem {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()

	var out []PersistenceItem
	shell, _, _ := k.GetStringValue("Shell")
	if shell != "" {
		item := newPersistItem("Winlogon", "Shell", shell, `HKLM\...\Winlogon`, "")
		if !strings.EqualFold(strings.TrimSpace(shell), "explorer.exe") {
			item = bump(item, 60, "Winlogon Shell 非默认值（explorer.exe），可能被劫持")
		}
		out = append(out, item)
	}
	userinit, _, _ := k.GetStringValue("Userinit")
	if userinit != "" {
		item := newPersistItem("Winlogon", "Userinit", userinit, `HKLM\...\Winlogon`, "")
		if !strings.Contains(strings.ToLower(userinit), `\system32\userinit.exe`) {
			item = bump(item, 60, "Winlogon Userinit 非默认值，可能被劫持")
		}
		out = append(out, item)
	}
	return out
}

func collectStartupFolders() []PersistenceItem {
	dirs := []string{}
	if appdata := os.Getenv("APPDATA"); appdata != "" {
		dirs = append(dirs, filepath.Join(appdata, `Microsoft\Windows\Start Menu\Programs\Startup`))
	}
	if pd := os.Getenv("ProgramData"); pd != "" {
		dirs = append(dirs, filepath.Join(pd, `Microsoft\Windows\Start Menu\Programs\Startup`))
	}

	var out []PersistenceItem
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || strings.EqualFold(e.Name(), "desktop.ini") {
				continue
			}
			full := filepath.Join(dir, e.Name())
			out = append(out, newPersistItem("启动文件夹", e.Name(), full, dir, ""))
		}
	}
	return out
}

type taskXML struct {
	Actions struct {
		Exec []struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
		} `xml:"Exec"`
	} `xml:"Actions"`
}

func decodeTaskXML(data []byte, task *taskXML) error {
	var order binary.ByteOrder
	if len(data) >= 2 {
		switch {
		case data[0] == 0xff && data[1] == 0xfe:
			order, data = binary.LittleEndian, data[2:]
		case data[0] == 0xfe && data[1] == 0xff:
			order, data = binary.BigEndian, data[2:]
		case data[1] == 0 && strings.ContainsRune("< \t\r\n", rune(data[0])):
			order = binary.LittleEndian
		case data[0] == 0 && strings.ContainsRune("< \t\r\n", rune(data[1])):
			order = binary.BigEndian
		}
	}
	if order == nil {
		return xml.Unmarshal(data, task)
	}
	if len(data)%2 != 0 {
		return fmt.Errorf("invalid UTF-16 task XML: odd byte length")
	}
	units := make([]uint16, len(data)/2)
	for i := range units {
		units[i] = order.Uint16(data[2*i:])
	}
	decoder := xml.NewDecoder(strings.NewReader(string(utf16.Decode(units))))
	decoder.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		switch {
		case strings.EqualFold(charset, "UTF-16"),
			order == binary.LittleEndian && strings.EqualFold(charset, "UTF-16LE"),
			order == binary.BigEndian && strings.EqualFold(charset, "UTF-16BE"):
			return input, nil
		default:
			return nil, fmt.Errorf("unexpected encoding %q for UTF-16 task XML", charset)
		}
	}
	return decoder.Decode(task)
}

func collectScheduledTasks() []PersistenceItem {
	root := filepath.Join(os.Getenv("SystemRoot"), `System32\Tasks`)
	if root == `System32\Tasks` {
		root = `C:\Windows\System32\Tasks`
	}
	return collectScheduledTasksAt(root, SourceFor(DimPersistence, "计划任务"))
}

func collectScheduledTasksAt(root string, scope SourceScope) []PersistenceItem {
	var out []PersistenceItem
	var read, denied, failed, malformed int
	countError := func(err error) {
		if os.IsPermission(err) {
			denied++
		} else {
			failed++
		}
	}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			if path == root {
				return err
			}
			countError(err)
			return nil
		}
		if info.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			countError(err)
			return nil
		}
		read++
		var t taskXML
		if decodeTaskXML(data, &t) != nil {
			malformed++
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		out = append(out, scoreWinTaskActions(t.Actions.Exec, rel, path)...)
		return nil
	})
	if err != nil {
		if scope.RecordFileErr(root, err, "") {
			return out
		}
		countError(err)
	}
	detail := fmt.Sprintf("已读 %d 个任务文件，权限失败 %d，其他读取失败 %d，XML 解析失败 %d", read, denied, failed, malformed)
	switch {
	case denied > 0:
		scope.Record(root, SourceNoPermission, read, detail)
	case malformed > 0:
		scope.HitLimit(root, read-malformed, detail)
	case failed > 0:
		scope.HitLimit(root, read, detail)
	default:
		scope.Read(root, read, detail)
	}
	return out
}

func collectAutoServices() []PersistenceItem {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Services`, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()

	names, _ := k.ReadSubKeyNames(-1)
	var out []PersistenceItem
	for _, name := range names {
		sk, err := registry.OpenKey(registry.LOCAL_MACHINE,
			`SYSTEM\CurrentControlSet\Services\`+name, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		start, _, _ := sk.GetIntegerValue("Start")
		img, _, _ := sk.GetStringValue("ImagePath")
		sk.Close()

		if start != 2 || img == "" { // 仅看自动启动（Start=2）
			continue
		}
		expanded, err := registry.ExpandString(img)
		if err == nil && expanded != "" {
			img = expanded
		}
		low := strings.ToLower(img)
		// 第三方/异常路径才纳入，过滤系统自带服务降噪
		if strings.Contains(low, `\windows\`) && !inTempDir(img) {
			continue
		}
		out = append(out, newPersistItem("自启服务", name, img, `HKLM\...\Services`, ""))
	}
	return out
}
