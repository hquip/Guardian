package forensics

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"guardian/model"
)

// CollectEvidence 采集 Windows 证据包：导出关键注册表 + 事件日志(.evtx) + Prefetch → zip + SHA256 清单。
func CollectEvidence(outPath string, collectHost func() model.HostInfo, _ func(model.SourceScope) MiddlewareEvidence) (string, error) {
	if outPath == "" {
		outPath = "guardian-evidence-" + time.Now().Format("20060102-150405") + ".zip"
	}
	tmp, err := os.MkdirTemp("", "gevi-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)

	regKeys := map[string]string{
		"Run-HKLM":     `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`,
		"Run-HKCU":     `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`,
		"RunOnce-HKLM": `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`,
		"Services":     `HKLM\SYSTEM\CurrentControlSet\Services`,
		"Winlogon":     `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`,
		"IFEO":         `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`,
	}
	for n, k := range regKeys {
		_ = exec.Command("reg", "export", k, filepath.Join(tmp, "reg_"+n+".reg"), "/y").Run()
	}
	for _, ch := range []string{"Security", "System", "Application", "Microsoft-Windows-PowerShell/Operational"} {
		safe := strings.ReplaceAll(ch, "/", "_")
		_ = exec.Command("wevtutil", "epl", ch, filepath.Join(tmp, "evtx_"+safe+".evtx")).Run()
	}
	if entries, e := os.ReadDir(`C:\Windows\Prefetch`); e == nil {
		_ = os.Mkdir(filepath.Join(tmp, "prefetch"), 0o755)
		n := 0
		for _, en := range entries {
			if n >= 300 {
				break
			}
			if strings.HasSuffix(strings.ToLower(en.Name()), ".pf") {
				if d, e2 := os.ReadFile(filepath.Join(`C:\Windows\Prefetch`, en.Name())); e2 == nil {
					_ = os.WriteFile(filepath.Join(tmp, "prefetch", en.Name()), d, 0o600)
					n++
				}
			}
		}
	}
	// 原始取证件：供离线工具(AppCompatCacheParser/AmcacheParser/SrumECmd)解析 ShimCache/Amcache/SRUM。
	rawDir := filepath.Join(tmp, "raw")
	_ = os.Mkdir(rawDir, 0o755)
	_ = exec.Command("reg", "save", `HKLM\SYSTEM`, filepath.Join(rawDir, "SYSTEM"), "/y").Run() // 含 AppCompatCache(ShimCache)
	for name, src := range map[string]string{
		"Amcache.hve": `C:\Windows\AppCompat\Programs\Amcache.hve`,
		"SRUDB.dat":   `C:\Windows\System32\sru\SRUDB.dat`,
	} {
		if d, e := os.ReadFile(src); e == nil { // 占用中通常读取失败，best-effort
			_ = os.WriteFile(filepath.Join(rawDir, name), d, 0o600)
		}
	}
	return zipDirWithManifest(tmp, outPath, collectHost)
}

// zipDirWithManifest 把目录打包成 zip，并写入每个文件的 SHA256 清单。
func zipDirWithManifest(srcDir, outPath string, collectHost func() model.HostInfo) (string, error) {
	zf, err := os.Create(outPath)
	if err != nil {
		return "", err
	}
	defer zf.Close()
	zw := zip.NewWriter(zf)
	defer zw.Close()

	host := collectHost()
	var manifest strings.Builder
	manifest.WriteString("Guardian Windows 证据包\n采集时间: " + time.Now().Format(time.RFC3339) + "\n")
	manifest.WriteString(fmt.Sprintf("主机: %s  %s %s\n\nSHA256  文件\n", host.Hostname, host.Platform, host.PlatformVer))

	count := 0
	_ = filepath.Walk(srcDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		data, e := os.ReadFile(path)
		if e != nil {
			return nil
		}
		rel, _ := filepath.Rel(srcDir, path)
		w, e2 := zw.Create("evidence/" + filepath.ToSlash(rel))
		if e2 != nil {
			return nil
		}
		_, _ = w.Write(data)
		sum := sha256.Sum256(data)
		manifest.WriteString(hex.EncodeToString(sum[:]) + "  " + filepath.ToSlash(rel) + "\n")
		count++
		return nil
	})
	if mw, e := zw.Create("evidence/MANIFEST.txt"); e == nil {
		_, _ = io.WriteString(mw, manifest.String())
	}
	return fmt.Sprintf("%s（已固定 %d 个证据文件 + MANIFEST.txt）", outPath, count), nil
}
