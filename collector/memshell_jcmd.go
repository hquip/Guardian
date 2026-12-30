package collector

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func locateJcmd(javaExe string) string {
	name := "jcmd"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	for _, bin := range javaToolDirs(javaExe) {
		if path, err := exec.LookPath(filepath.Join(bin, name)); err == nil {
			return path
		}
	}
	path, _ := exec.LookPath(name)
	return path
}

// CollectJVMSnapshot collects a read-only forensic snapshot from a JVM.
func CollectJVMSnapshot(pid int32, javaExe string) (string, error) {
	return CollectJVMSnapshotContext(context.Background(), pid, javaExe)
}

// CollectJVMSnapshotContext allows cancellation when the requesting client disconnects.
func CollectJVMSnapshotContext(ctx context.Context, pid int32, javaExe string) (string, error) {
	if pid <= 0 {
		return "", fmt.Errorf("非法 JVM PID: %d", pid)
	}
	jcmd := locateJcmd(javaExe)
	if jcmd == "" {
		return "", fmt.Errorf("找不到 jcmd：请安装 JDK 并配置 JAVA_HOME 或 PATH")
	}
	var out strings.Builder
	fmt.Fprintf(&out, "Guardian JVM 现场快照 | PID %d | %s\n", pid, time.Now().UTC().Format(time.RFC3339))
	succeeded := false
	for _, diagnostic := range []string{"VM.command_line", "VM.flags", "VM.classloader_stats", "Thread.print"} {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		fmt.Fprintf(&out, "\n===== %s =====\n", diagnostic)
		commandCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		cmd := exec.CommandContext(commandCtx, jcmd, strconv.FormatInt(int64(pid), 10), diagnostic)
		cmd.WaitDelay = time.Second
		var capture jcmdOutput
		cmd.Stdout, cmd.Stderr = &capture, &capture
		err := cmd.Run()
		if commandCtx.Err() != nil {
			err = commandCtx.Err()
		}
		cancel()
		if err := ctx.Err(); err != nil {
			return "", err
		}
		out.WriteString(capture.buf.String())
		out.WriteByte('\n')
		if capture.truncated {
			out.WriteString("[输出超过 4 MiB，已截断]\n")
		}
		if err != nil {
			fmt.Fprintf(&out, "[采集失败: %v]\n", err)
		} else {
			succeeded = true
		}
	}
	if !succeeded {
		return "", fmt.Errorf("jcmd 无法读取 JVM PID %d：请确认进程仍在运行、允许 Attach 且采集用户有权限", pid)
	}
	return out.String(), nil
}

type jcmdOutput struct {
	buf       strings.Builder
	truncated bool
}

func (b *jcmdOutput) Write(p []byte) (int, error) {
	const maxOutput = 4 * 1024 * 1024
	n := len(p)
	if remaining := maxOutput - b.buf.Len(); n > remaining {
		b.truncated = true
		p = p[:remaining]
	}
	b.buf.Write(p)
	return n, nil
}
