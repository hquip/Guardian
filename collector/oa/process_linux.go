//go:build linux

package oa

import (
	"io"
	"os"
	"strings"

	"guardian/collector/shared"
)

func processRoots(c *oaCheck) []string {
	f, err := os.Open("/proc")
	if err != nil {
		c.fileError("/proc", err)
		return nil
	}
	defer f.Close()
	var roots []string
	count := 0
	for !shared.ScanAborted() {
		names, err := f.Readdirnames(128)
		for _, pid := range names {
			if pid == "" || strings.Trim(pid, "0123456789") != "" {
				continue
			}
			if count == maxProcesses || len(roots) >= maxProcessRoots {
				c.src.HitLimit("/proc", count, "达到 OA 进程发现上限")
				return roots
			}
			count++
			base := "/proc/" + pid
			if cwd, err := os.Readlink(base + "/cwd"); err == nil {
				addProcessPath(&roots, cwd)
			} else if !os.IsNotExist(err) {
				c.fileError(base+"/cwd", err)
			}
			path := base + "/cmdline"
			f, err := os.Open(path)
			if err != nil {
				if !os.IsNotExist(err) {
					c.fileError(path, err)
				}
				continue
			}
			const limit = 16 << 10
			data, err := io.ReadAll(io.LimitReader(f, limit+1))
			f.Close()
			if err != nil {
				c.fileError(path, err)
				continue
			}
			if len(data) > limit {
				c.src.HitLimit(path, limit, "命令行达到字节上限")
				data = data[:limit]
				if end := strings.LastIndexByte(string(data), 0); end >= 0 {
					data = data[:end]
				} else {
					continue
				}
			}
			for _, arg := range strings.Split(string(data), "\x00") {
				for _, value := range strings.Split(arg, ":") {
					addProcessPath(&roots, value)
				}
			}
		}
		if err != nil {
			if err != io.EOF {
				c.fileError("/proc", err)
			} else {
				c.src.Read("/proc", count, "已检查进程安装路径")
			}
			break
		}
	}
	return roots
}
