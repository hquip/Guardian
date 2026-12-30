//go:build windows

package collector

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// CollectForensicsPersist 汇总 Windows 新增的本地提权/加固面取证，并入「自启/持久化」维度。
func CollectForensicsPersist(days int) forensicsPersistSnapshot {
	var out []PersistenceItem
	out = append(out, CollectServicePrivEsc()...)
	out = append(out, CollectHardeningWin()...)
	out = append(out, CollectPersistBlindspotWin()...) // A 组：持久化盲区
	out = append(out, CollectCredentialExposure()...)  // C 组：凭据明文残留
	out = append(out, CollectNetAuditWin()...)         // D 组：网络面审计
	out = append(out, CollectIntegrityWin()...)        // E 组：系统完整性
	out = append(out, CollectHardeningExtraWin()...)   // F 组：加固审计扩展
	out = append(out, CollectNamedPipesWin()...)
	out = append(out, CollectUnsignedDLLsWin()...)
	out = append(out, CollectPersistExtendedWin()...)
	out = append(out, CollectRemoteAndTunnelWin()...)
	return forensicsPersistSnapshot{findings: out}
}

// RefreshForensicsPersist 「近 N 天」快速重扫时的刷新入口。Windows 侧这些取证项均为配置态、与日期窗
// 无关，直接复用基线结果，避免重复采集与条目翻倍。
func RefreshForensicsPersist(base []PersistenceItem, days int) []PersistenceItem {
	return base
}

// CollectConfigTimeline 见 conffiles_windows.go；CollectWebServerLogs 见 weblog_extra_windows.go。
// 这两项原先在本文件里 `return nil`，注释写的是「Linux 概念」——那句话不成立，
// 只有路径是 Linux 独有的。

// CollectEvidence 采集 Windows 证据包：导出关键注册表 + 事件日志(.evtx) + Prefetch → zip + SHA256 清单。
func CollectEvidence(outPath string) (string, error) {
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
	return zipDirWithManifest(tmp, outPath)
}

// zipDirWithManifest 把目录打包成 zip，并写入每个文件的 SHA256 清单。
func zipDirWithManifest(srcDir, outPath string) (string, error) {
	zf, err := os.Create(outPath)
	if err != nil {
		return "", err
	}
	defer zf.Close()
	zw := zip.NewWriter(zf)
	defer zw.Close()

	host := CollectHost()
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

// DumpProcessMem 用 comsvcs.dll MiniDump 转储进程完整内存（取证留样，需管理员）。
func DumpProcessMem(pid int, outPath string) (string, error) {
	if outPath == "" {
		outPath = fmt.Sprintf("guardian-pid%d.dmp", pid)
	}
	abs, _ := filepath.Abs(outPath)
	out, err := exec.Command("rundll32.exe", `C:\Windows\System32\comsvcs.dll`, "MiniDump", strconv.Itoa(pid), abs, "full").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("MiniDump 失败(需管理员): %v %s", err, strings.TrimSpace(string(out)))
	}
	fi, e := os.Stat(abs)
	if e != nil {
		return "", fmt.Errorf("dump 文件未生成")
	}
	return fmt.Sprintf("%s（%d 字节，来自 PID %d）", abs, fi.Size(), pid), nil
}

// ProcessGraph 输出某进程的取证画像：路径、加载模块、网络连接。
func ProcessGraph(pid int) string {
	sp := strconv.Itoa(pid)
	body := `$ErrorActionPreference='SilentlyContinue'
$p=Get-Process -Id ` + sp + `
if(-not $p){ $json='{"err":"no such pid"}' } else {
$mods=@($p.Modules | Select-Object -First 150 | ForEach-Object { [string]$_.FileName })
$conns=@(Get-NetTCPConnection -OwningProcess ` + sp + ` | ForEach-Object { [string]($_.RemoteAddress+':'+$_.RemotePort+' '+$_.State) })
$json=@{ path=[string]$p.Path; modules=$mods; conns=$conns } | ConvertTo-Json -Compress -Depth 4 }`
	data := psRunJSON(body, 30*time.Second)
	if len(data) == 0 {
		return fmt.Sprintf("PID %d 画像获取失败", pid)
	}
	var r struct {
		Path    string   `json:"path"`
		Modules []string `json:"modules"`
		Conns   []string `json:"conns"`
		Err     string   `json:"err"`
	}
	if json.Unmarshal(data, &r) != nil || r.Err != "" {
		return fmt.Sprintf("PID %d 画像不可用: %s", pid, r.Err)
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("PID %d 取证画像\n  路径: %s\n  加载模块(%d):\n", pid, r.Path, len(r.Modules)))
	for _, m := range r.Modules {
		b.WriteString("    " + m + "\n")
	}
	b.WriteString(fmt.Sprintf("  网络连接(%d):\n", len(r.Conns)))
	for _, c := range r.Conns {
		b.WriteString("    " + c + "\n")
	}
	return b.String()
}
