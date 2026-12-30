//go:build windows

package forensics

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
)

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
	data := shared.PSRunJSON(body, 30*time.Second)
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
