package memshell

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"guardian/agents/clr"
	"guardian/collector/shared"
	"guardian/model"
)

var clrScanOn atomic.Bool

var errCLRAgentNotBundled = errors.New("CLR agent not bundled")

type memHelperStderr struct{ text []byte }

func (b *memHelperStderr) Write(p []byte) (int, error) {
	b.text = append(b.text, p[:min(len(p), 4096-len(b.text))]...)
	return len(p), nil
}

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

func prepareCLRScanFiles() (helper, output string, err error) {
	return prepareCLRScanFilesFrom(clr.PublishFS)
}

func prepareCLRScanFilesFrom(fsys fs.FS) (helper, output string, err error) {
	const publishDir = "publish"
	st, err := fs.Stat(fsys, publishDir+"/clrscan.dll")
	if errors.Is(err, fs.ErrNotExist) || (err == nil && st.IsDir()) {
		return "", "", errCLRAgentNotBundled
	}
	if err != nil {
		return "", "", err
	}
	dir, err := os.MkdirTemp("", "guardian-clr-*")
	if err != nil {
		return "", "", err
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(dir)
		}
	}()
	entries, err := fs.ReadDir(fsys, publishDir)
	if err != nil {
		return "", "", err
	}
	for _, e := range entries {
		if e.IsDir() || e.Name() == ".gitkeep" {
			continue
		}
		data, err := fs.ReadFile(fsys, publishDir+"/"+e.Name())
		if err != nil {
			return "", "", err
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), data, 0o600); err != nil {
			return "", "", err
		}
	}
	helper = filepath.Join(dir, "clrscan.dll")
	output, err = createMemShellTempFile(dir, "result-*.json", nil)
	if err != nil {
		return "", "", err
	}
	return helper, output, nil
}

// clrScan 用 ClrMD helper 读取目标 .NET 进程 CLR，枚举「内存加载的程序集」(无磁盘 + 非 Emit =
// Assembly.Load(byte[])，.NET 内存马典型)。仅 -clr-scan 开启且能定位 dotnet 运行时时执行。
func clrScan(pid int32) ([]string, model.SourceState, string) {
	if !clrScanOn.Load() {
		return nil, "", ""
	}
	helper, out, err := prepareCLRScanFiles()
	if errors.Is(err, errCLRAgentNotBundled) {
		return nil, model.SourceMissingDep, "此 Guardian 未内置 ClrMD helper，请先运行 make build-clr-agent 再重新构建 Guardian"
	}
	if err != nil {
		return nil, model.SourceNoPermission, "无法在临时目录释放内置 ClrMD helper: " + err.Error()
	}
	defer os.RemoveAll(filepath.Dir(helper))

	dotnet := locateDotnet()
	if dotnet == "" {
		return nil, model.SourceMissingDep, "未找到 dotnet 运行时，无法执行 -clr-scan"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, dotnet, helper, strconv.Itoa(int(pid)), out)
	var stderr memHelperStderr
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	if ctx.Err() != nil {
		return nil, model.SourceHitLimit, "ClrMD helper 执行超过 40 秒"
	}
	return readCLRScanResult(out, runErr, string(stderr.text))
}

func readCLRScanResult(out string, runErr error, stderr string) ([]string, model.SourceState, string) {
	f, err := os.Open(out)
	if err != nil {
		if runErr != nil {
			return clrRunFailure(runErr, stderr)
		}
		if errors.Is(err, os.ErrNotExist) {
			return nil, model.SourceMissingDep, "ClrMD helper 未产出结果文件"
		}
		return nil, model.SourceNoPermission, "无法打开 CLR 结果：" + err.Error()
	}
	defer f.Close()
	const maxResult = 4 * 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(f, maxResult+1))
	if err != nil {
		return nil, model.SourceNoPermission, "无法读取 CLR 结果：" + err.Error()
	}
	if len(data) > maxResult {
		return nil, model.SourceHitLimit, "CLR 结果超过 4 MiB"
	}
	var failure struct{ Error string }
	if json.Unmarshal(data, &failure) == nil && failure.Error != "" {
		if runErr == nil {
			runErr = errors.New("ClrMD helper 返回错误对象")
		}
		return clrRunFailure(runErr, failure.Error+"\n"+stderr)
	}
	if runErr != nil {
		return clrRunFailure(runErr, stderr)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, model.SourceMissingDep, "ClrMD helper 结果文件为空"
	}
	var arr []struct {
		Module   *string `json:"module"`
		Assembly *string `json:"assembly"`
	}
	if err := json.Unmarshal(data, &arr); err != nil {
		return nil, model.SourceMissingDep, "ClrMD helper 输出 JSON 解析失败：" + err.Error()
	}
	if arr == nil {
		return nil, model.SourceMissingDep, "ClrMD helper 输出 JSON 不是结果数组"
	}
	var res []string
	for _, e := range arr {
		if e.Module == nil && e.Assembly == nil {
			return nil, model.SourceMissingDep, "ClrMD helper 输出条目缺少模块和程序集字段"
		}
		m := "(匿名内存程序集)"
		if e.Module != nil && *e.Module != "" {
			m = *e.Module
		} else if e.Assembly != nil && *e.Assembly != "" {
			m = *e.Assembly
		}
		res = append(res, ".NET 内存加载程序集(无磁盘 class): "+m)
	}
	return res, model.SourceRead, ""
}

func clrRunFailure(err error, diagnostic string) ([]string, model.SourceState, string) {
	diagnostic = strings.ToLower(diagnostic)
	for _, reason := range []string{"access is denied", "access denied", "permission denied", "operation not permitted", "unauthorizedaccessexception", "e_accessdenied", "0x80070005"} {
		if strings.Contains(diagnostic, reason) {
			return nil, model.SourceNoPermission, fmt.Sprintf("ClrMD helper 无法访问目标（%s）：%v", reason, err)
		}
	}
	if errors.Is(err, os.ErrPermission) {
		return nil, model.SourceNoPermission, "无法执行 ClrMD helper：" + err.Error()
	}
	return nil, model.SourceMissingDep, "ClrMD helper 未能完成（检查 .NET 运行时与 ClrMD 依赖）：" + err.Error()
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
		if shared.FileExists(c) {
			return c
		}
	}
	return ""
}
