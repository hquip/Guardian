//go:build linux

package devops

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"os/user"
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
			if p.javaPackage("jenkins.war") != "" {
				p.home = jenkinsProcessHome(dir)
			}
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

func jenkinsProcessHome(dir string) string {
	if home := procHomeFromEnvironment(filepath.Join(dir, "environ")); home != "" {
		return home
	}
	f, err := os.Open(filepath.Join(dir, "status"))
	if err != nil {
		return ""
	}
	defer f.Close()
	scan := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for scan.Scan() {
		if line, ok := strings.CutPrefix(scan.Text(), "Uid:"); ok {
			fields := strings.Fields(line)
			if len(fields) != 0 {
				if u, err := user.LookupId(fields[0]); err == nil && filepath.IsAbs(u.HomeDir) {
					return u.HomeDir
				}
			}
			break
		}
	}
	return ""
}

func procHomeFromEnvironment(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	r := bufio.NewReader(io.LimitReader(f, 64<<10))
	for {
		entry, err := r.ReadSlice(0)
		if err == nil {
			if value, ok := bytes.CutPrefix(entry[:len(entry)-1], []byte("HOME=")); ok && filepath.IsAbs(string(value)) {
				return string(value)
			}
			continue
		}
		if err != bufio.ErrBufferFull {
			return ""
		}
		for err == bufio.ErrBufferFull {
			_, err = r.ReadSlice(0)
		}
		if err != nil {
			return ""
		}
	}
}
