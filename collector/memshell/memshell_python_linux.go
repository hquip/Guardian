//go:build linux

package memshell

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"guardian/model"
)

//go:embed memshell_python.py
var pythonProbe string

func inspectPython(pid int32) runtimeEvidence {
	gdb, err := exec.LookPath("gdb")
	if err != nil {
		return runtimeEvidence{state: model.SourceMissingDep, detail: "未找到 gdb"}
	}
	if info, err := os.Stat(gdb); err != nil || !trustedJavaFileForUser(info, os.Geteuid()) {
		return runtimeEvidence{state: model.SourceMissingDep, detail: "gdb 不是可信的调试器可执行文件"}
	}
	root, err := os.Stat(fmt.Sprintf("/proc/%d/root", pid))
	if err != nil {
		return runtimeEvidence{state: model.SourceNoPermission, detail: err.Error()}
	}
	local, err := os.Stat("/")
	if err != nil || !os.SameFile(root, local) {
		return runtimeEvidence{state: model.SourceUnsupported, detail: "目标与检查器共享根目录的条件不满足"}
	}
	targetNS, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/mnt", pid))
	if err != nil {
		return runtimeEvidence{state: model.SourceNoPermission, detail: err.Error()}
	}
	localNS, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil || targetNS != localNS {
		return runtimeEvidence{state: model.SourceUnsupported, detail: "Python 目标位于不同挂载命名空间"}
	}
	dir, err := os.MkdirTemp("/tmp", "guardian-python-")
	if err != nil {
		return runtimeEvidence{state: model.SourceNoPermission, detail: err.Error()}
	}
	defer os.RemoveAll(dir)
	out, err := os.OpenFile(filepath.Join(dir, "result.json"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return runtimeEvidence{state: model.SourceNoPermission, detail: err.Error()}
	}
	defer out.Close()
	if os.Geteuid() == 0 {
		uid, gid, err := jvmTargetFileOwner(pid)
		if err == nil {
			err = out.Chown(uid, gid)
		}
		if err == nil && uid != 0 {
			err = os.Chmod(dir, 0711)
		}
		if err != nil {
			return runtimeEvidence{state: model.SourceNoPermission, detail: "无法为目标 Python 安置私有结果文件"}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	script := fmt.Sprintf("type(lambda: None)(compile(%s, '<guardian-runtime>', 'exec'), {'_guardian_path': %s})()",
		pythonJSONLiteral(pythonProbe), pythonJSONLiteral(out.Name()))
	cmd := exec.CommandContext(ctx, gdb,
		"--nx", "--nh", "--batch", "-iex", "set auto-load off", "-iex", "set debuginfod enabled off",
		"-p", fmt.Sprint(pid),
		"-ex", "set scheduler-locking off",
		"-ex", "set unwindonsignal on",
		"-ex", "set $guardian_gil = ((int (*)(void)) PyGILState_Ensure)()",
		"-ex", fmt.Sprintf("set $guardian_result = ((int (*)(const char *)) PyRun_SimpleString)(%q)", script),
		"-ex", "call ((void (*)(int)) PyGILState_Release)($guardian_gil)",
		"-ex", "detach",
	)
	var diagnostic strings.Builder
	cmd.Stdout, cmd.Stderr = io.Discard, &pythonDiagnostics{b: &diagnostic}
	err = cmd.Run()
	if ctx.Err() != nil {
		return runtimeEvidence{state: model.SourceHitLimit, detail: "gdb 附着或 Python 枚举超时；请确认目标服务状态"}
	}
	output := strings.ToLower(diagnostic.String())
	switch {
	case strings.Contains(output, "no symbol"):
		return runtimeEvidence{state: model.SourceUnsupported, detail: "gdb 无法定位 CPython 检查所需的运行时符号"}
	case strings.Contains(output, "ptrace"), strings.Contains(output, "not permitted"), strings.Contains(output, "permission denied"):
		return runtimeEvidence{state: model.SourceNoPermission, detail: "gdb 无法附着目标（ptrace 权限或系统策略限制）"}
	case err != nil:
		return runtimeEvidence{state: model.SourceNoPermission, detail: "gdb 未能完成目标 Python 检查"}
	}
	data, err := io.ReadAll(io.LimitReader(out, runtimeResultLimit+1))
	if err != nil {
		return runtimeEvidence{state: model.SourceNoPermission, detail: "无法读取 Python 运行时结果文件"}
	}
	return parseRuntimeResult("Python", data)
}

func pythonJSONLiteral(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

type pythonDiagnostics struct{ b *strings.Builder }

func (d *pythonDiagnostics) Write(p []byte) (int, error) {
	n := min(len(p), 8192-d.b.Len())
	_, _ = d.b.Write(p[:n])
	return len(p), nil
}
