//go:build linux

package devops

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"guardian/model"
)

func openDevOpsFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

func devopsProcesses(src model.SourceScope) []devopsProcess {
	d := devopsCheck{src: src, platform: "进程"}
	var out []devopsProcess
	denied, truncated := 0, 0
	for _, entry := range d.entries("/proc") {
		if _, err := strconv.Atoi(entry.Name()); err != nil || !entry.IsDir() {
			continue
		}
		dir := filepath.Join("/proc", entry.Name())
		f, err := os.Open(filepath.Join(dir, "cmdline"))
		if err != nil {
			if !os.IsNotExist(err) {
				denied++
			}
			continue
		}
		const limit = 64 << 10
		b, err := io.ReadAll(io.LimitReader(f, limit+1))
		f.Close()
		if err != nil {
			if !os.IsNotExist(err) {
				denied++
			}
			continue
		}
		if len(b) > limit {
			truncated++
			continue
		}
		if len(b) == 0 {
			continue
		}
		p := devopsProcess{args: strings.Split(string(bytes.TrimSuffix(b, []byte{0})), "\x00")}
		switch p.executable() {
		case "java", "grafana", "grafana-server", "gitlab-runner", "zabbix_server", "zabbix_agentd", "zabbix_agent2":
			p.cwd, _ = os.Readlink(filepath.Join(dir, "cwd"))
			out = append(out, p)
		}
	}
	if denied > 0 {
		src.NoPermission("/proc/*/cmdline", "部分进程命令行不可读取")
	}
	if truncated > 0 {
		src.HitLimit("/proc/*/cmdline", truncated, "部分进程命令行超过读取上限")
	}
	return out
}
