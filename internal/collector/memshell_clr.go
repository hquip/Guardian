package collector

import (
	"context"
	"embed"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// clrPublishFS 内置的 .NET 内存马检测 helper(ClrMD)，编译自 clragent/。运行需宿主有 .NET 运行时。
//
//go:embed clragent/publish/*
var clrPublishFS embed.FS

var clrScanOn atomic.Bool

// SetCLRScan 开关 Option C（.NET CLR 深度内存马检测）。默认关：需 .NET 运行时且读取目标 CLR，
// 仅在 -clr-scan 显式开启时执行。
func SetCLRScan(on bool) { clrScanOn.Store(on) }

// isDotNetProc 判断是否 .NET/IIS 进程（Option C 的目标）。
func isDotNetProc(name string) bool {
	n := strings.ToLower(name)
	for _, w := range []string{"w3wp", "iisexpress", "dotnet"} {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

var (
	clrOnce sync.Once
	clrDir  string
)

func extractClrHelper() string {
	clrOnce.Do(func() {
		dir := filepath.Join(os.TempDir(), "guardian-clrscan")
		if os.MkdirAll(dir, 0o755) != nil {
			return
		}
		entries, err := clrPublishFS.ReadDir("clragent/publish")
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			data, err := clrPublishFS.ReadFile("clragent/publish/" + e.Name())
			if err != nil {
				continue
			}
			_ = os.WriteFile(filepath.Join(dir, e.Name()), data, 0o644)
		}
		if fileExists(filepath.Join(dir, "clrscan.dll")) {
			clrDir = dir
		}
	})
	return clrDir
}

// clrScan 用 ClrMD helper 读取目标 .NET 进程 CLR，枚举「内存加载的程序集」(无磁盘 + 非 Emit =
// Assembly.Load(byte[])，.NET 内存马典型)。仅 -clr-scan 开启且能定位 dotnet 运行时时执行。
func clrScan(pid int32) ([]string, SourceState, string) {
	if !clrScanOn.Load() {
		return nil, "", ""
	}
	dotnet := locateDotnet()
	if dotnet == "" {
		return nil, SourceMissingDep, "未找到 dotnet 运行时，无法执行 -clr-scan"
	}
	dir := extractClrHelper()
	if dir == "" {
		return nil, SourceNoPermission, "无法在临时目录释放内置 ClrMD helper"
	}
	out := filepath.Join(os.TempDir(), "guardian-clr-"+strconv.Itoa(int(pid))+".json")
	_ = os.Remove(out)
	defer os.Remove(out)

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, dotnet, filepath.Join(dir, "clrscan.dll"), strconv.Itoa(int(pid)), out)
	runErr := cmd.Run()

	data, err := os.ReadFile(out)
	if err != nil || len(data) == 0 {
		if runErr != nil {
			return nil, SourceNoPermission, "ClrMD helper 执行失败（可能权限不足或运行时不匹配）：" + runErr.Error()
		}
		return nil, SourceNotFound, "ClrMD helper 未产出结果文件"
	}
	var arr []struct {
		Module   string `json:"module"`
		Assembly string `json:"assembly"`
	}
	if json.Unmarshal(data, &arr) != nil {
		return nil, SourceNotFound, "ClrMD helper 输出 JSON 解析失败"
	}
	var res []string
	for _, e := range arr {
		m := e.Module
		if m == "" {
			m = e.Assembly
		}
		if m == "" {
			m = "(匿名内存程序集)"
		}
		res = append(res, ".NET 内存加载程序集(无磁盘 class): "+m)
	}
	return res, SourceRead, ""
}

// locateDotnet 定位 dotnet 运行时（运行内置 ClrMD helper 用）。
func locateDotnet() string {
	name := "dotnet"
	if runtime.GOOS == "windows" {
		name = "dotnet.exe"
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	var cands []string
	if r := os.Getenv("DOTNET_ROOT"); r != "" {
		cands = append(cands, filepath.Join(r, name))
	}
	if runtime.GOOS == "windows" {
		cands = append(cands, `C:\Program Files\dotnet\dotnet.exe`, `C:\Program Files (x86)\dotnet\dotnet.exe`)
	} else {
		cands = append(cands, "/usr/bin/dotnet", "/usr/local/bin/dotnet", "/usr/share/dotnet/dotnet")
	}
	for _, c := range cands {
		if fileExists(c) {
			return c
		}
	}
	return ""
}
