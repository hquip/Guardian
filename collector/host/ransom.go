package host

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

// ransomNoteNames 勒索信常见文件名片段（小写）。
var ransomNoteNames = []string{
	"readme", "read_me", "decrypt", "how_to", "how-to", "howtodecrypt", "restore",
	"recover", "unlock", "ransom", "_readme", "help_decrypt", "files_encrypted",
	"your_files", "yourfiles", "!!!", "attention", "解密", "勒索", "恢复文件",
}

// ransomNoteExt 勒索信常见后缀。
var ransomNoteExt = map[string]bool{
	".txt": true, ".html": true, ".htm": true, ".hta": true, ".rtf": true,
}

// ransomKeywords 勒索信正文关键词（命中越多越确定，小写匹配）。
var ransomKeywords = []string{
	"bitcoin", "btc wallet", "monero", "decrypt your", "decryptor", "decryption key",
	"your files have been encrypted", "files are encrypted", "all your files",
	"tor browser", ".onion", "ransom", "pay ", "payment", "encrypted by",
	"比特币", "赎金", "解密密钥", "文件已被加密", "已被加密", "恢复您的文件", "付款",
}

// ransomScanDirs 返回需要扫描勒索信的目录（仅顶层 readdir，避免全盘遍历）。
func ransomScanDirs() []string {
	var dirs []string
	if runtime.GOOS == "windows" {
		// 各盘符根目录（勒索病毒常把勒索信丢到每个盘根；桌面也可能被重定向到其它盘）
		for c := 'C'; c <= 'Z'; c++ {
			root := string(c) + `:\`
			if fi, err := os.Stat(root); err == nil && fi.IsDir() {
				dirs = append(dirs, root)
			}
		}
		dirs = append(dirs, `C:\Users\Public`, `C:\Users\Public\Desktop`)
		if entries, err := os.ReadDir(`C:\Users`); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					u := filepath.Join(`C:\Users`, e.Name())
					dirs = append(dirs, u, filepath.Join(u, "Desktop"), filepath.Join(u, "Documents"),
						filepath.Join(u, "Downloads"), filepath.Join(u, "OneDrive", "Desktop"))
				}
			}
		}
	} else {
		dirs = append(dirs, "/root", "/tmp", "/var/www", "/srv", "/home")
		if entries, err := os.ReadDir("/home"); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					dirs = append(dirs, filepath.Join("/home", e.Name()),
						filepath.Join("/home", e.Name(), "Desktop"))
				}
			}
		}
	}
	return dirs
}

// CollectRansomNotes 在常见目录顶层扫描勒索信文件（文件名命中 + 正文勒索关键词），上报为高危。
func CollectRansomNotes() []model.PersistenceItem {
	var out []model.PersistenceItem
	seen := map[string]bool{}
	for _, dir := range ransomScanDirs() {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			low := strings.ToLower(name)
			if !ransomNoteExt[strings.ToLower(filepath.Ext(name))] {
				continue
			}
			_, nameHit := shared.MatchAny(low, ransomNoteNames)
			if !nameHit {
				continue // 先按文件名粗筛，降低开销与误报
			}
			path := filepath.Join(dir, name)
			if seen[path] {
				continue
			}
			seen[path] = true
			fi, err := e.Info()
			if err != nil || fi.Size() > 128*1024 {
				continue
			}
			content := strings.ToLower(string(shared.ReadHead(path, 64*1024)))
			kw := 0
			for _, k := range ransomKeywords {
				if strings.Contains(content, k) {
					kw++
				}
			}
			if kw == 0 {
				continue // 文件名像勒索信但正文无勒索特征 → 跳过（避免误报正常 README）
			}
			item := shared.NewPersistItem("勒索信", name, path, dir, "")
			item = shared.BumpPersistence(item, 80, "疑似勒索病毒勒索信（文件名+正文命中 "+shared.Itoa(kw)+" 项勒索特征）")
			out = append(out, item)
		}
	}
	return out
}
