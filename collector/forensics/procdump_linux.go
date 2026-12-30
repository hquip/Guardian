//go:build linux

package forensics

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"guardian/collector/shared"
)

// DumpProcessMem 将指定进程的可读内存段 dump 到文件（取证留样，供离线分析/YARA 扫描）。
func DumpProcessMem(pid int, outPath string) (string, error) {
	if outPath == "" {
		outPath = fmt.Sprintf("guardian-pid%d-mem.dump", pid)
	}
	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return "", err
	}
	mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return "", err
	}
	defer mem.Close()
	out, err := os.Create(outPath)
	if err != nil {
		return "", err
	}
	defer out.Close()

	var total int64
	for _, line := range strings.Split(string(maps), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || !strings.HasPrefix(f[1], "r") {
			continue // 仅 dump 可读段
		}
		rng := strings.SplitN(f[0], "-", 2)
		if len(rng) != 2 {
			continue
		}
		start, e1 := strconv.ParseUint(rng[0], 16, 64)
		end, e2 := strconv.ParseUint(rng[1], 16, 64)
		if e1 != nil || e2 != nil || end <= start {
			continue
		}
		size := end - start
		if size > 256*1024*1024 {
			continue // 跳过超大段，避免 dump 爆盘
		}
		buf := make([]byte, size)
		n, _ := mem.ReadAt(buf, int64(start))
		if n > 0 {
			out.Write(buf[:n])
			total += int64(n)
		}
	}
	return fmt.Sprintf("%s（%d 字节，来自 PID %d）", outPath, total, pid), nil
}

// ProcessGraph 输出某进程的取证画像：可执行、命令行、打开的 socket/文件、deleted 内存映射。
func ProcessGraph(pid int) string {
	base := fmt.Sprintf("/proc/%d", pid)
	if _, err := os.Stat(base); err != nil {
		return fmt.Sprintf("PID %d 不存在", pid)
	}
	var b strings.Builder
	exe, _ := os.Readlink(base + "/exe")
	b.WriteString(fmt.Sprintf("PID %d 取证画像\n  exe : %s\n  cmd : %s\n", pid, exe, shared.ProcCmdline(strconv.Itoa(pid))))
	if fds, err := os.ReadDir(base + "/fd"); err == nil {
		var socks, files []string
		for _, fd := range fds {
			tgt, _ := os.Readlink(base + "/fd/" + fd.Name())
			switch {
			case strings.HasPrefix(tgt, "socket:"):
				socks = append(socks, tgt)
			case strings.HasPrefix(tgt, "/"):
				files = append(files, tgt)
			}
		}
		b.WriteString(fmt.Sprintf("  打开 socket(%d): %s\n", len(socks), strings.Join(capList(socks, 8), ", ")))
		b.WriteString(fmt.Sprintf("  打开文件(%d): %s\n", len(files), strings.Join(capList(files, 12), ", ")))
	}
	for _, line := range strings.Split(shared.ReadFileLimit(base+"/maps", 1<<20), "\n") {
		if strings.Contains(line, "(deleted)") {
			b.WriteString("  [deleted 映射] " + strings.TrimSpace(line) + "\n")
		}
	}
	return b.String()
}

func capList(ss []string, n int) []string {
	if len(ss) > n {
		return append(ss[:n:n], "…")
	}
	return ss
}
