//go:build linux

package shared

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// procCmdline 读取进程命令行（/proc/pid/cmdline 以 NUL 分隔参数）。
func ProcCmdline(pid string) string {
	data := ReadFileLimit("/proc/"+pid+"/cmdline", 8192)
	return strings.TrimSpace(strings.ReplaceAll(data, "\x00", " "))
}

// readFileLimit 读取文件前 limit 字节（防止超大文件撑爆内存）。
func ReadFileLimit(path string, limit int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if limit <= 0 {
		limit = 64 * 1024
	}
	buf := make([]byte, limit)
	n, _ := f.Read(buf)
	if n <= 0 {
		return ""
	}
	return string(buf[:n])
}

// runCmd 执行命令并返回 stdout（失败返回空串），带 20s 超时；用于 getcap 等系统工具。
func RunCmd(name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return ""
	}
	return string(out)
}

func ReadLinuxLines(path string) []string {
	lines, _ := ScanLinuxLines(path)
	return lines
}

func ScanLinuxLines(path string) ([]string, error) {
	var lines []string
	_, err := VisitLinuxLines(path, func(line string) bool {
		lines = append(lines, line)
		return true
	})
	return lines, err
}

// VisitLinuxLines streams lines until visit returns false or the input ends.
func VisitLinuxLines(path string, visit func(string) bool) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		n++
		if !visit(sc.Text()) {
			break
		}
	}
	return n, sc.Err()
}

func LinuxHomeDirs() []string {
	dirs := []string{"/root"}
	entries, err := os.ReadDir("/home")
	if err == nil {
		for _, e := range entries {
			if e.IsDir() {
				dirs = append(dirs, filepath.Join("/home", e.Name()))
			}
		}
	}
	return dirs
}

func TrimLinuxLine(s string) string {
	for len(s) > 0 {
		c := s[len(s)-1]
		if c == '\n' || c == '\r' || c == ' ' || c == 0 || c == '\t' {
			s = s[:len(s)-1]
		} else {
			break
		}
	}
	return s
}
